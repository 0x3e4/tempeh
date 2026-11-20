package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/netguard"
	"github.com/0x3e4/tempeh/internal/state"
)

// Address lists (feeds.lists) on the dashboard: what each holds and how it
// stands, and for admins adding and removing one. A list changed here goes
// into tempeh.yaml, which a reload takes up; where tempeh does not write the
// file, the lists are changed there.

// FeedInfo is an address list as configured and as it stands.
type FeedInfo struct {
	Name string `json:"name"`
	// URL is where it comes from, without credentials and query: a key may
	// be in either. File is a list on disk.
	URL  string `json:"url,omitempty"`
	File string `json:"file,omitempty"`
	// Key names the key it is fetched with (greynoise), never the key.
	Key string `json:"key,omitempty"`
	// Secret: its link holds a token, kept as a secret; URL is without it.
	Secret bool `json:"secret,omitempty"`
	// Preset is the service's list it is (<service>/<list>).
	Preset string `json:"preset,omitempty"`
	feed.Status
}

// FeedsReport is the lists and whether the dashboard may change them.
type FeedsReport struct {
	Lists  []FeedInfo `json:"lists"`
	Every  string     `json:"every,omitempty"` // how often they are fetched
	Writes bool       `json:"writes"`          // changes go into tempeh.yaml
	Why    string     `json:"why,omitempty"`   // why not
}

func (a *API) listFeeds(w http.ResponseWriter, _ *http.Request) {
	status := map[string]feed.Status{}
	for _, st := range a.Edge.Feeds.Status() {
		status[st.Name] = st
	}
	rep := FeedsReport{Lists: []FeedInfo{}}
	for _, src := range a.Edge.Feeds.Sources() {
		st := status[src.Name]
		st.Name = src.Name
		rep.Lists = append(rep.Lists, FeedInfo{Name: src.Name, URL: feed.Shown(src.URL), File: src.File, Key: src.Key, Secret: src.URLSecret, Preset: src.Preset, Status: st})
	}
	if c := a.Config(); c != nil && c.Feeds.Every > 0 {
		rep.Every = c.Feeds.Every.String()
	}
	fs := a.configFileState()
	rep.Writes, rep.Why = fs.Writes, fs.Why
	writeJSON(w, http.StatusOK, rep)
}

// FeedRequest adds a list from a URL. A file list is set in tempeh.yaml:
// the dashboard does not name files on the server for tempeh to read. A
// URL with a token of its own (feed.TokenURL: a GreyNoise Block list's
// tokenized link) is kept as a secret, as the alerts' are: tempeh.yaml,
// the audit log and the dashboard see it without the token.
type FeedRequest struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Key names the service whose key it is fetched with (greynoise for a
	// GreyNoise Block list), sent only to that service's hosts.
	Key string `json:"key"`
	// Preset adds a list a service offers (<service>/<list>): tempeh.yaml
	// gets the preset, and the URL only for a list of the account's own.
	Preset string `json:"preset"`
}

func (a *API) addFeed(w http.ResponseWriter, r *http.Request) {
	var req FeedRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	tokened := feed.TokenURL(req.URL)
	if tokened && req.Key != "" {
		// The token in the link is what the server asks for: no key with it.
		writeErr(w, http.StatusBadRequest, "feeds: "+req.Name+": a link with its own token goes without a key")
		return
	}
	reg := a.Config().Services()
	var src feed.Source
	var item map[string]any
	if req.Preset != "" {
		if req.Key != "" {
			writeErr(w, http.StatusBadRequest, "feeds: a preset brings its key: leave key out")
			return
		}
		s, it, err := presetFeed(reg, req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		src, item = s, it
		req.Name = src.Name
		if _, ok := item["url"]; !ok {
			tokened = false // the definition's URL, not a link of the account's own
		}
	} else {
		src = feed.Source{Name: req.Name, URL: req.URL, Key: req.Key}
		if err := config.ResolveFeed(&src, reg); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		item = map[string]any{"name": req.Name, "url": req.URL}
		if req.Key != "" {
			item["key"] = req.Key
		}
	}
	if err := src.Check(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := url.Parse(strings.ReplaceAll(src.URL, "{key}", "KEY"))
	if err != nil || u.Hostname() == "" {
		writeErr(w, http.StatusBadRequest, "feeds: "+req.Name+": not a URL")
		return
	}
	// An address is checked now; a name is checked at every connection.
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if why := netguard.Refused(ip); why != "" {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("feeds: %s: %s is %s", req.Name, ip, why))
			return
		}
	}
	note(r, "name", req.Name, "url", feed.Shown(src.URL))
	if req.Preset != "" {
		note(r, "preset", src.Preset)
	}
	if tokened {
		note(r, "token", "kept as a secret")
	}
	if src.Key != "" {
		note(r, "key", src.Key) // which key it goes with, never the key
	}
	if slices.ContainsFunc(a.Edge.Feeds.Sources(), func(s feed.Source) bool { return s.Name == req.Name }) {
		writeErr(w, http.StatusConflict, "a list named "+req.Name+" is there already")
		return
	}
	if !a.feedsInFile(w) {
		return
	}
	secret := state.SecretFeedURL + req.Name
	if tokened {
		if a.Secrets == nil {
			writeErr(w, http.StatusConflict, "no secrets are kept here: set this list in tempeh.yaml")
			return
		}
		// The secret first: the reload that the change brings fetches it.
		if err := a.Secrets.Set(secret, req.URL, a.actor(r)); err != nil {
			failed(w, err)
			return
		}
		item["url"], item["url_secret"] = feed.Shown(req.URL), true
	}
	if a.inFile(w, r, ConfigOp{Append: []string{"feeds", "lists"}, Item: item, Named: req.Name}) {
		a.listFeeds(w, r)
	} else if tokened {
		_ = a.Secrets.Set(secret, "", a.actor(r)) // the list did not come: nor does its link stay
	}
}

func (a *API) removeFeed(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	note(r, "name", name)
	if !slices.ContainsFunc(a.Edge.Feeds.Sources(), func(s feed.Source) bool { return s.Name == name }) {
		writeErr(w, http.StatusNotFound, "no list is named "+name)
		return
	}
	if !a.feedsInFile(w) {
		return
	}
	if a.inFile(w, r, ConfigOp{Remove: []string{"feeds", "lists"}, Named: name}) {
		// The reload the change brought says whether it went: a list the
		// file names in a way the change did not find stays, and says so.
		if slices.ContainsFunc(a.Edge.Feeds.Sources(), func(s feed.Source) bool { return s.Name == name }) {
			writeErr(w, http.StatusConflict, "the list "+name+" is still in tempeh.yaml: take it out there")
			return
		}
		if a.Secrets != nil {
			_ = a.Secrets.Set(state.SecretFeedURL+name, "", a.actor(r)) // its link, if it was a secret
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// feedsInFile reports whether a change to the lists can go into
// tempeh.yaml; the lists have no other place, so otherwise it answers why.
func (a *API) feedsInFile(w http.ResponseWriter) bool {
	yes, handled := a.toFile(w)
	switch {
	case handled:
		return false
	case !yes:
		writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change feeds.lists there")
		return false
	}
	return true
}
