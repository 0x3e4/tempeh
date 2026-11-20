package api

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/intel"
)

// The services tempeh may ask about clients (integrations): their
// definitions, whether their key is set, and the lists they offer, for the
// dashboard's integrations page. A key is set here as a secret, as
// GreyNoise's is; a list is added from a preset under /api/feeds.

// ServiceKey is a service's key and where it comes from: its environment
// variable, which wins, or the secret the dashboard kept, both as its
// definition names them (GreyNoise's are TEMPEH_GREYNOISE_KEY and
// greynoise.key, which its lookups read too). A value that is not one word
// counts as none: a key never holds a space or a control character.
func ServiceKey(cfg *config.Config, secrets map[string]string, id string) (key, from string) {
	p := cfg.Services().Provider(id)
	if p == nil || p.Key == nil {
		return "", ""
	}
	if v := strings.TrimSpace(os.Getenv(p.Key.Env)); v != "" && oneWord(v) {
		return v, fromEnv
	}
	if v := secrets[p.Key.Secret]; v != "" && oneWord(v) {
		return v, fromDashboard
	}
	return "", ""
}

// oneWord reports whether a key is one word of printable characters.
func oneWord(s string) bool {
	return !strings.ContainsFunc(s, func(c rune) bool { return c <= ' ' || c == 0x7f || c > 0x7e })
}

// ServiceKeys are the keys of every service that takes one, by id: what
// a change of secrets is compared against, to fetch a service's lists
// again when its key changed.
func ServiceKeys(cfg *config.Config, secrets map[string]string) map[string]string {
	out := map[string]string{}
	for _, p := range cfg.Services().Providers() {
		if p.Key != nil {
			out[p.ID], _ = ServiceKey(cfg, secrets, p.ID)
		}
	}
	return out
}

// ServiceList is a list a service offers, as the dashboard shows it.
type ServiceList struct {
	Ref    string `json:"ref"` // preset: <service>/<name>
	Name   string `json:"name"`
	Title  string `json:"title"`
	Note   string `json:"note,omitempty"`
	URL    string `json:"url,omitempty"` // without {key} filled in
	Own    bool   `json:"own,omitempty"` // a link of the account's own
	Keyed  bool   `json:"keyed,omitempty"`
	Format string `json:"format,omitempty"`
	Taken  bool   `json:"taken,omitempty"` // a list of that name is there already
}

// ServiceKeyInfo is how a service's key stands: never the key.
type ServiceKeyInfo struct {
	Set  bool   `json:"set"`
	From string `json:"from,omitempty"` // env, dashboard
	Env  string `json:"env"`
	Get  string `json:"get,omitempty"`
	// Hosts it goes to, and nowhere else.
	Hosts []string `json:"hosts"`
}

// ServiceInfo is a service, for the dashboard.
type ServiceInfo struct {
	ID      string          `json:"id"`
	Title   string          `json:"title"`
	Site    string          `json:"site,omitempty"`
	License string          `json:"license,omitempty"`
	From    string          `json:"from"` // built in, or its file
	Key     *ServiceKeyInfo `json:"key,omitempty"`
	Lists   []ServiceList   `json:"lists"`
}

// ServicesReport lists the services.
type ServicesReport struct {
	Services []ServiceInfo `json:"services"`
	Dir      string        `json:"dir,omitempty"` // integrations.dir
	Secrets  bool          `json:"secrets"`       // keys can be kept here
}

func (a *API) servicesReport() ServicesReport {
	cfg, sec := a.Config(), a.secretValues()
	taken := map[string]bool{}
	for _, s := range a.Edge.Feeds.Sources() {
		taken[s.Name] = true
	}
	rep := ServicesReport{Services: []ServiceInfo{}, Dir: cfg.Integrations.Dir, Secrets: a.Secrets != nil}
	for _, p := range cfg.Services().Providers() {
		si := ServiceInfo{ID: p.ID, Title: p.Title, Site: p.Site, License: p.License, From: p.From, Lists: []ServiceList{}}
		if !p.BuiltIn() {
			si.From = "integrations.dir" // not the server's paths
		}
		if p.Key != nil {
			v, from := ServiceKey(cfg, sec, p.ID)
			si.Key = &ServiceKeyInfo{Set: v != "", From: from, Env: p.Key.Env, Get: p.Key.Get, Hosts: p.Key.Hosts}
		}
		for _, l := range p.Lists {
			si.Lists = append(si.Lists, ServiceList{Ref: p.ID + "/" + l.Name, Name: l.Name, Title: l.Title, Note: l.Note,
				URL: feed.Shown(l.URL), Own: l.Own, Keyed: l.Keyed, Format: l.Format, Taken: taken[l.Name]})
		}
		rep.Services = append(rep.Services, si)
	}
	return rep
}

func (a *API) secretValues() map[string]string {
	if a.Secrets == nil {
		return map[string]string{}
	}
	return a.Secrets.Values()
}

func (a *API) listServices(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.servicesReport())
}

// ServiceKeyRequest sets a service's key; "" takes out the one kept here.
type ServiceKeyRequest struct {
	Key string `json:"key"`
}

func (a *API) setServiceKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "service", id)
	p := a.Config().Services().Provider(id)
	if p == nil || p.Key == nil {
		writeErr(w, http.StatusNotFound, "no service "+id+" takes a key")
		return
	}
	var req ServiceKeyRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	k := strings.TrimSpace(req.Key)
	if len(k) > 512 || strings.ContainsFunc(k, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
		writeErr(w, http.StatusBadRequest, "key: "+p.Title+"'s key, one word")
		return
	}
	switch {
	case a.Secrets == nil:
		writeErr(w, http.StatusConflict, "this tempeh keeps no secrets: set "+p.Key.Env)
		return
	case os.Getenv(p.Key.Env) != "":
		writeErr(w, http.StatusConflict, "the key is set by "+p.Key.Env+": change it there")
		return
	}
	note(r, "key", map[bool]string{true: "set", false: "taken out"}[k != ""]) // never the key
	if err := a.Secrets.Set(p.Key.Secret, k, a.actor(r)); err != nil {
		failed(w, err)
		return
	}
	a.listServices(w, r)
}

// presetFeed makes the list a preset names, for tempeh.yaml: the preset and
// what only the person adding it knows (a link of their own); the rest
// comes from the definition at every load.
func presetFeed(reg *intel.Registry, req FeedRequest) (feed.Source, map[string]any, error) {
	p, l, err := reg.Preset(req.Preset)
	if err != nil {
		return feed.Source{}, nil, err
	}
	name := req.Name
	if name == "" {
		name = l.Name
	}
	src := feed.Source{Name: name, Preset: p.ID + "/" + l.Name}
	item := map[string]any{"name": name, "preset": src.Preset}
	if l.Own {
		src.URL = req.URL
		item["url"] = req.URL
	}
	if err := config.ResolveFeed(&src, reg); err != nil {
		return feed.Source{}, nil, err
	}
	return src, item, nil
}
