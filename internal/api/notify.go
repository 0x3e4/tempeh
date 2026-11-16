package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/netguard"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

// Notifications on the dashboard: where alerts go and which. The Apprise
// server, its destinations and key can hold credentials, so what the
// dashboard sets of them is kept as a secret (state.Secrets), never in
// tempeh.yaml and never shown again; the rest (which events, the tag, the
// batch, the attack threshold) goes into tempeh.yaml. An environment
// variable wins over both, and the dashboard says so.

// Where a setting comes from.
const (
	fromEnv       = "env"
	fromDashboard = "dashboard"
	fromFile      = "tempeh.yaml"
)

// NotifyOptions are the notification options in effect: tempeh.yaml's
// notify, with what the dashboard kept as secrets in place of the server,
// the destinations and the key, unless an environment variable sets them.
func NotifyOptions(cfg *config.Config, secrets map[string]string) notify.Options {
	o := cfg.Notify
	if v := secrets[state.SecretAppriseURL]; v != "" && os.Getenv("TEMPEH_APPRISE_URL") == "" {
		o.AppriseURL = v
	}
	if v := secrets[state.SecretAppriseURLs]; v != "" && os.Getenv("TEMPEH_APPRISE_URLS") == "" {
		o.URLs = strings.Fields(v)
	}
	if v := secrets[state.SecretAppriseKey]; v != "" {
		o.Key = v
	}
	return o
}

// notifyFrom says where a setting comes from: its environment variable,
// the dashboard's secrets, tempeh.yaml, or nowhere ("").
func notifyFrom(env, secret string, inFile bool, secrets map[string]string) string {
	switch {
	case env != "" && os.Getenv(env) != "":
		return fromEnv
	case secrets[secret] != "":
		return fromDashboard
	case inFile:
		return fromFile
	}
	return ""
}

// NotifyReport is how alerts are sent, for admins: the secrets only as set
// or not and where from.
type NotifyReport struct {
	On     bool   `json:"on"`               // an Apprise server is set
	Server string `json:"server,omitempty"` // without credentials or query
	// ServerFrom, DestinationsFrom, KeyFrom: env, dashboard, tempeh.yaml.
	ServerFrom       string   `json:"server_from,omitempty"`
	Destinations     int      `json:"destinations"` // Apprise URLs tempeh names; 0: the server's own
	DestinationsFrom string   `json:"destinations_from,omitempty"`
	KeySet           bool     `json:"key_set"` // a configuration key on the server
	KeyFrom          string   `json:"key_from,omitempty"`
	Tag              string   `json:"tag,omitempty"`
	Events           []string `json:"events"`
	Kinds            []Kind   `json:"kinds"`
	Batch            string   `json:"batch"`
	AttackBlocks     int      `json:"attack_blocks_per_min"`
	// Writes: events, tag, batch and the threshold can be changed (they go
	// into tempeh.yaml); Why not.
	Writes bool   `json:"writes"`
	Why    string `json:"why,omitempty"`
	// What happened so far on this worker.
	Sent        uint64                  `json:"sent"`
	Failed      uint64                  `json:"failed"`
	Dropped     uint64                  `json:"dropped"`
	LastSent    time.Time               `json:"last_sent,omitzero"`
	LastFailure *notify.DeliveryFailure `json:"last_failure,omitempty"`
}

// Kind is a kind of event and what it means.
type Kind struct {
	Kind  string `json:"kind"`
	Means string `json:"means"`
}

// shownServer is the Apprise server as the dashboard shows it.
func shownServer(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

func (a *API) getNotify(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.notifyReport())
}

func (a *API) notifyReport() NotifyReport {
	cfg, sec := a.Config(), a.Secrets.Values()
	n := a.Edge.Notifier
	o := n.Options()
	rep := NotifyReport{On: o.AppriseURL != "", Server: shownServer(o.AppriseURL),
		ServerFrom:       notifyFrom("TEMPEH_APPRISE_URL", state.SecretAppriseURL, cfg.Notify.AppriseURL != "", sec),
		Destinations:     len(o.URLs),
		DestinationsFrom: notifyFrom("TEMPEH_APPRISE_URLS", state.SecretAppriseURLs, len(cfg.Notify.URLs) > 0, sec),
		KeySet:           o.Key != "",
		KeyFrom:          notifyFrom("", state.SecretAppriseKey, cfg.Notify.Key != "", sec),
		Tag:              o.Tag, Events: slices.Clone(o.Events), Batch: o.Batch.String(), AttackBlocks: o.AttackBlocksPerMin,
		LastSent: n.LastSent(), LastFailure: n.LastFailure()}
	if n != nil {
		rep.Sent, rep.Failed, rep.Dropped = n.Sent.Load(), n.Failed.Load(), n.Dropped.Load()
	}
	if rep.Events == nil {
		rep.Events = []string{}
	}
	for _, k := range notify.Kinds {
		rep.Kinds = append(rep.Kinds, Kind{Kind: k.Kind, Means: k.Means})
	}
	fs := a.configFileState()
	rep.Writes, rep.Why = fs.Writes, fs.Why
	return rep
}

// NotifyRequest changes the notifications. A field left out stays as it
// is; an empty server, destinations or key takes out what the dashboard
// set (tempeh.yaml's, if any, applies again).
type NotifyRequest struct {
	Server       *string   `json:"server"`
	Destinations *[]string `json:"destinations"`
	Key          *string   `json:"key"`
	Tag          *string   `json:"tag"`
	Events       *[]string `json:"events"`
	Batch        *string   `json:"batch"`
	AttackBlocks *int      `json:"attack_blocks_per_min"`
}

var (
	validKey = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	validTag = regexp.MustCompile(`^[A-Za-z0-9_., -]{0,128}$`)
)

const maxDestinations = 20

func (a *API) setNotify(w http.ResponseWriter, r *http.Request) {
	var req NotifyRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if a.Secrets == nil && (req.Server != nil || req.Destinations != nil || req.Key != nil) {
		writeErr(w, http.StatusConflict, "this tempeh keeps no secrets: set them with TEMPEH_APPRISE_URL and TEMPEH_APPRISE_URLS")
		return
	}
	var changed []string
	secrets := map[string]string{}

	// Every field is checked before anything is written.
	if req.Server != nil {
		s := strings.TrimSpace(*req.Server)
		if os.Getenv("TEMPEH_APPRISE_URL") != "" {
			writeErr(w, http.StatusConflict, "the Apprise server is set by TEMPEH_APPRISE_URL: change it there")
			return
		}
		if s != "" {
			if err := checkServer(s); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		secrets[state.SecretAppriseURL] = s
		changed = append(changed, "server")
		note(r, "server", shownServer(s))
	}
	if req.Destinations != nil {
		if os.Getenv("TEMPEH_APPRISE_URLS") != "" {
			writeErr(w, http.StatusConflict, "the destinations are set by TEMPEH_APPRISE_URLS: change them there")
			return
		}
		var dests []string
		for _, d := range *req.Destinations {
			if d = strings.TrimSpace(d); d == "" {
				continue
			}
			if len(d) > 2000 || strings.ContainsAny(d, " \t\r\n") || !strings.Contains(d, "://") {
				writeErr(w, http.StatusBadRequest, "a destination is one Apprise URL, such as ntfy://ntfy.sh/my-topic or discord://id/token")
				return
			}
			dests = append(dests, d)
		}
		if len(dests) > maxDestinations {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("at most %d destinations", maxDestinations))
			return
		}
		secrets[state.SecretAppriseURLs] = strings.Join(dests, "\n")
		changed = append(changed, "destinations")
		note(r, "destinations", len(dests)) // how many, never which: they hold tokens
	}
	if req.Key != nil {
		k := strings.TrimSpace(*req.Key)
		if k != "" && !validKey.MatchString(k) {
			writeErr(w, http.StatusBadRequest, "key: letters, digits, - and _, as apprise-api names configurations")
			return
		}
		secrets[state.SecretAppriseKey] = k
		changed = append(changed, "key")
		note(r, "key", map[bool]string{true: "set", false: "taken out"}[k != ""])
	}

	cur := a.Config().Notify
	var ops []ConfigOp
	if req.Tag != nil {
		t := strings.TrimSpace(*req.Tag)
		if !validTag.MatchString(t) {
			writeErr(w, http.StatusBadRequest, "tag: letters, digits, spaces, commas, dots, - and _")
			return
		}
		if t != cur.Tag {
			ops = append(ops, ConfigOp{Set: []string{"notify", "tag"}, Value: t})
			changed = append(changed, "tag")
		}
	}
	if req.Events != nil {
		events := []string{}
		for _, e := range *req.Events {
			if !slices.ContainsFunc(notify.Kinds, func(k struct{ Kind, Means string }) bool { return k.Kind == e }) {
				writeErr(w, http.StatusBadRequest, "events: "+strconv.Quote(e)+" is not a kind of event")
				return
			}
			if !slices.Contains(events, e) {
				events = append(events, e)
			}
		}
		if !slices.Equal(events, cur.Events) {
			ops = append(ops, ConfigOp{Set: []string{"notify", "events"}, Value: events})
			changed = append(changed, "events")
			note(r, "events", strings.Join(events, ","))
		}
	}
	if req.Batch != nil {
		d, err := time.ParseDuration(*req.Batch)
		if err != nil || d < time.Second || d > 10*time.Minute {
			writeErr(w, http.StatusBadRequest, "batch: from 1s to 10m, such as 30s")
			return
		}
		if d != cur.Batch {
			ops = append(ops, ConfigOp{Set: []string{"notify", "batch"}, Value: d.String()})
			changed = append(changed, "batch")
		}
	}
	if req.AttackBlocks != nil {
		if *req.AttackBlocks < 0 || *req.AttackBlocks > 1_000_000 {
			writeErr(w, http.StatusBadRequest, "attack_blocks_per_min: from 0 (off) to 1000000")
			return
		}
		if *req.AttackBlocks != cur.AttackBlocksPerMin {
			ops = append(ops, ConfigOp{Set: []string{"notify", "attack_blocks_per_min"}, Value: *req.AttackBlocks})
			changed = append(changed, "attack_blocks_per_min")
		}
	}
	note(r, "changed", strings.Join(changed, ","))

	if len(ops) > 0 {
		yes, handled := a.toFile(w)
		switch {
		case handled:
			return
		case !yes:
			writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change notify there")
			return
		}
		if !a.inFile(w, r, ops...) {
			return
		}
	}
	by := a.actor(r)
	for _, name := range state.SecretNames { // in a fixed order
		if v, ok := secrets[name]; ok {
			if err := a.Secrets.Set(name, v, by); err != nil {
				failed(w, err)
				return
			}
		}
	}
	// The secrets' hook told the notifier; a change only in tempeh.yaml
	// reached it with the reload. Either way it runs with what is set now.
	writeJSON(w, http.StatusOK, a.notifyReport())
}

// checkServer says what is wrong with an Apprise server's address, if
// anything: http or https, a host, and not the cloud's metadata.
func checkServer(s string) error {
	u, err := url.Parse(s)
	switch {
	case err != nil || len(s) > 2000:
		return fmt.Errorf("server: not a URL")
	case u.Scheme != "http" && u.Scheme != "https":
		return fmt.Errorf("server: http:// or https://, such as http://apprise:8000")
	case u.Hostname() == "":
		return fmt.Errorf("server: a URL with a host, such as http://apprise:8000")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if why := netguard.Metadata(ip); why != "" {
			return fmt.Errorf("server: %s is %s", ip, why)
		}
	}
	return nil
}

// testNotify sends a test message now and says how it went.
func (a *API) testNotify(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := a.Edge.Notifier.Test(ctx, a.actor(r)); err != nil {
		note(r, "outcome", "failure", "err", err.Error())
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.notifyReport())
}
