package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/lookup"
)

// LookupOptions are a service's lookup options in effect: tempeh.yaml's
// lookups.<id>, the defaults where it leaves a limit out, and the key as
// the service keys have it. A lookup stays off with privacy.addresses:
// pseudonymize (it would send clients' addresses to a third party), and
// one that requires a key stays off without it.
func LookupOptions(cfg *config.Config, secrets map[string]string, id string) lookup.Options {
	p := cfg.Services().Provider(id)
	if p == nil || p.Lookup == nil {
		return lookup.Options{}
	}
	s := cfg.Lookups[id]
	o := lookup.Options{Enabled: s.Enabled, DailyLimit: config.DefaultLookupLimit, MinScore: config.DefaultLookupScore, Cache: s.Cache}
	if s.DailyLimit != nil {
		o.DailyLimit = *s.DailyLimit
	}
	if s.MinScore != nil {
		o.MinScore = *s.MinScore
	}
	if o.Cache == 0 {
		o.Cache = p.Lookup.Cache
	}
	if p.Lookup.Key != "" {
		o.Key, _ = ServiceKey(cfg, secrets, id)
	}
	if why := LookupOffWhy(cfg, secrets, id); why != "" {
		o.Enabled = false
	}
	return o
}

// LookupOffWhy is why a lookup turned on in tempeh.yaml stays off, "" if it
// does not.
func LookupOffWhy(cfg *config.Config, secrets map[string]string, id string) string {
	p := cfg.Services().Provider(id)
	switch {
	case p == nil || p.Lookup == nil:
		return "no service of that name has a lookup"
	case cfg.Privacy.Addresses == "pseudonymize":
		return "privacy.addresses is pseudonymize: tempeh sends no address to a third party"
	case p.Lookup.Key == "required":
		if k, _ := ServiceKey(cfg, secrets, id); k == "" {
			return p.Title + " needs a key: set it under service keys, or " + p.Key.Env
		}
	}
	return ""
}

// LookupField is a field rules read, for the dashboard.
type LookupField struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Note string `json:"note,omitempty"`
}

// LookupReport is a service's lookup, for admins: its definition's
// account, its settings and how it stands; the key only as set or not.
type LookupReport struct {
	ID         string        `json:"id"`
	Title      string        `json:"title"`
	Site       string        `json:"site,omitempty"`
	License    string        `json:"license,omitempty"`
	Note       string        `json:"note,omitempty"`
	Page       string        `json:"page,omitempty"` // with {ip}
	Fields     []LookupField `json:"fields"`
	NeedsKey   bool          `json:"needs_key,omitempty"`
	KeySet     bool          `json:"key_set,omitempty"`
	Enabled    bool          `json:"enabled"` // as tempeh.yaml says
	On         bool          `json:"on"`      // and looking up
	OffWhy     string        `json:"off_why,omitempty"`
	DailyLimit int           `json:"daily_limit"`
	MinScore   int           `json:"min_score"`
	Cache      string        `json:"cache"`
	IPv4Only   bool          `json:"ipv4_only,omitempty"`
	lookup.Status
}

// LookupsReport lists the lookups and whether the dashboard may change
// them in tempeh.yaml.
type LookupsReport struct {
	Lookups []LookupReport `json:"lookups"`
	Writes  bool           `json:"writes"`
	Why     string         `json:"why,omitempty"`
}

func (a *API) lookupsReport() LookupsReport {
	cfg, sec := a.Config(), a.secretValues()
	rep := LookupsReport{Lookups: []LookupReport{}}
	for _, p := range cfg.Services().Providers() {
		if p.Lookup == nil {
			continue
		}
		o := LookupOptions(cfg, sec, p.ID)
		lr := LookupReport{ID: p.ID, Title: p.Title, Site: p.Site, License: p.License, Note: p.Lookup.Note, Page: p.Lookup.Page,
			NeedsKey: p.Lookup.Key == "required", Enabled: cfg.Lookups[p.ID].Enabled, DailyLimit: o.DailyLimit, MinScore: o.MinScore,
			Cache: o.Cache.String(), IPv4Only: p.Lookup.IPv4Only, Fields: []LookupField{}}
		for _, f := range p.Lookup.Fields {
			lr.Fields = append(lr.Fields, LookupField{Name: f.Name, Type: f.Type, Note: f.Note})
		}
		if p.Key != nil && p.Lookup.Key != "" {
			k, _ := ServiceKey(cfg, sec, p.ID)
			lr.KeySet = k != ""
		}
		if lr.Enabled {
			lr.OffWhy = LookupOffWhy(cfg, sec, p.ID)
		}
		if c := a.Edge.Lookups.Client(p.ID); c != nil {
			lr.On = c.Options().Enabled
			lr.Status = c.Status()
		}
		rep.Lookups = append(rep.Lookups, lr)
	}
	fs := a.configFileState()
	rep.Writes, rep.Why = fs.Writes, fs.Why
	return rep
}

func (a *API) listLookups(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.lookupsReport())
}

// LookupRequest changes a lookup's settings; a field left out stays.
type LookupRequest struct {
	Enabled    *bool   `json:"enabled"`
	DailyLimit *int    `json:"daily_limit"`
	MinScore   *int    `json:"min_score"`
	Cache      *string `json:"cache"`
}

func (a *API) setLookup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "service", id)
	cfg := a.Config()
	p := cfg.Services().Provider(id)
	if p == nil || p.Lookup == nil {
		writeErr(w, http.StatusNotFound, "no service "+id+" has a lookup")
		return
	}
	var req LookupRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	cur := cfg.Lookups[id]
	eff := LookupOptions(cfg, a.secretValues(), id)
	var ops []ConfigOp
	var changed []string
	at := func(k string) []string { return []string{"lookups", id, k} }
	// put writes a value that differs from the one in effect; one that is
	// the default again comes out of tempeh.yaml, so a default changed in a
	// definition or a release reaches it.
	put := func(k string, v, now, def any, inFile bool) {
		switch {
		case v == now:
		case v == def && inFile:
			ops, changed = append(ops, ConfigOp{Delete: at(k)}), append(changed, k)
		case v != def:
			ops, changed = append(ops, ConfigOp{Set: at(k), Value: v}), append(changed, k)
		}
	}
	if req.Enabled != nil && *req.Enabled != cur.Enabled {
		ops, changed = append(ops, ConfigOp{Set: at("enabled"), Value: *req.Enabled}), append(changed, "enabled")
	}
	if req.DailyLimit != nil {
		if *req.DailyLimit < 0 || *req.DailyLimit > 1_000_000 {
			writeErr(w, http.StatusBadRequest, "daily_limit: from 0 to 1000000")
			return
		}
		put("daily_limit", *req.DailyLimit, eff.DailyLimit, config.DefaultLookupLimit, cur.DailyLimit != nil)
	}
	if req.MinScore != nil {
		if *req.MinScore < 0 || *req.MinScore > 1000 {
			writeErr(w, http.StatusBadRequest, "min_score: from 0 (only what tempeh acted on) to 1000")
			return
		}
		put("min_score", *req.MinScore, eff.MinScore, config.DefaultLookupScore, cur.MinScore != nil)
	}
	if req.Cache != nil {
		d, err := time.ParseDuration(*req.Cache)
		if err != nil || d < time.Minute || d > 30*24*time.Hour {
			writeErr(w, http.StatusBadRequest, "cache: from 1m to 720h, such as 24h")
			return
		}
		put("cache", d.String(), eff.Cache.String(), p.Lookup.Cache.String(), cur.Cache != 0)
	}
	note(r, "changed", strings.Join(changed, ","))
	if len(ops) > 0 {
		yes, handled := a.toFile(w)
		switch {
		case handled:
			return
		case !yes:
			writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change lookups there")
			return
		}
		if !a.inFile(w, r, ops...) {
			return
		}
	}
	a.listLookups(w, r)
}

// LookupCheck is what a service says of one address, asked now.
type LookupCheck struct {
	IP     string         `json:"ip"`
	Found  bool           `json:"found"`
	Values map[string]any `json:"values"`
}

// checkLookup asks a service about one address now, for an admin trying
// it: it counts against the daily limit.
func (a *API) checkLookup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "service", id)
	c := a.Edge.Lookups.Client(id)
	if c == nil {
		writeErr(w, http.StatusNotFound, "no service "+id+" has a lookup")
		return
	}
	var req struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil || ip.Zone() != "" {
		writeErr(w, http.StatusBadRequest, "ip: an address without a zone, such as 203.0.113.7")
		return
	}
	note(r, "ip", a.shown(ip.String()))
	if why := LookupOffWhy(a.Config(), a.secretValues(), id); why != "" && !strings.HasPrefix(why, "no service") {
		writeErr(w, http.StatusConflict, why)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res, err := c.Lookup(ctx, ip)
	if err != nil {
		note(r, "outcome", "failure", "err", err.Error())
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, LookupCheck{IP: ip.Unmap().String(), Found: res.Found, Values: res.Values})
}

// LookupState is a lookup in the status, for every role: whether it looks
// up, today's count, and what the search takes of its answers (names from
// its definition; nothing of its key but whether one is missing).
type LookupState struct {
	ID         string            `json:"id"`
	Title      string            `json:"title"`
	On         bool              `json:"on"`
	OffWhy     string            `json:"off_why,omitempty"`
	Lookups    int64             `json:"lookups_today"`
	DailyLimit int               `json:"daily_limit"`
	Full       bool              `json:"full,omitempty"`
	Paused     time.Time         `json:"paused_until,omitzero"` // the service's allowance is used up until then
	LastLookup time.Time         `json:"last_lookup,omitzero"`
	Key        string            `json:"key"`            // the marker's name in logs and the search
	Page       string            `json:"page,omitempty"` // with {ip}
	Fields     []LookupFieldName `json:"fields"`
}

// LookupFieldName is a lookup field as the search names it.
type LookupFieldName struct {
	Key  string   `json:"key"`
	Name string   `json:"name"`
	Type string   `json:"type"`
	Enum []string `json:"enum,omitempty"`
	Note string   `json:"note,omitempty"`
}

func (a *API) lookupStates() []LookupState {
	cfg := a.Config()
	if cfg == nil {
		return nil
	}
	sec := a.secretValues()
	var out []LookupState
	for _, d := range engine.LookupDefs() {
		if !cfg.Lookups[d.ID].Enabled {
			continue
		}
		o := LookupOptions(cfg, sec, d.ID)
		s := LookupState{ID: d.ID, Title: d.Title, OffWhy: LookupOffWhy(cfg, sec, d.ID), DailyLimit: o.DailyLimit, Key: d.Key, Page: d.Page,
			Fields: []LookupFieldName{}}
		for _, f := range d.Fields {
			s.Fields = append(s.Fields, LookupFieldName{Key: f.Key, Name: f.Name, Type: f.Type, Enum: f.Enum, Note: f.Note})
		}
		if c := a.Edge.Lookups.Client(d.ID); c != nil {
			st := c.Status()
			s.On, s.Lookups, s.Full, s.Paused, s.LastLookup = c.Options().Enabled, st.Lookups, st.Full, st.Paused, st.LastLookup
		}
		out = append(out, s)
	}
	return out
}
