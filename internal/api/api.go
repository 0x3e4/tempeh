// Package api is the admin API used by `tempeh ctl`. It must never be
// exposed to the internet: bind it to localhost or an internal network.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// API serves the admin endpoints.
type API struct {
	Edge    *edge.Server
	Token   string
	Reload  func() (*config.Diagnostics, error)
	Started time.Time
}

// Handler returns the HTTP handler. /healthz and /metrics need no token.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /metrics", a.metrics)

	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if a.Token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(a.Token)) != 1 {
				writeErr(w, http.StatusUnauthorized, "missing or invalid token")
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /v1/status", auth(a.status))
	mux.HandleFunc("GET /v1/rules", auth(a.rules))
	mux.HandleFunc("POST /v1/reload", auth(a.reload))
	mux.HandleFunc("GET /v1/bans", auth(a.listBans))
	mux.HandleFunc("POST /v1/bans", auth(a.addBan))
	mux.HandleFunc("DELETE /v1/bans/{id}", auth(a.removeBan))
	mux.HandleFunc("GET /v1/events", auth(a.listEvents))
	mux.HandleFunc("GET /v1/events/{id}", auth(a.getEvent))
	mux.HandleFunc("GET /v1/clients/{ip}", auth(a.client))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// Status is the response of GET /v1/status.
type Status struct {
	Uptime    string            `json:"uptime"`
	Rules     map[string]int    `json:"rules"`
	Counters  map[string]uint64 `json:"counters"`
	Clients   int               `json:"tracked_clients"`
	Bans      int               `json:"bans"`
	Dropped   uint64            `json:"events_dropped"`
	Threshold engine.Thresholds `json:"thresholds"`
}

func (a *API) counters() map[string]uint64 {
	c := &a.Edge.Counters
	return map[string]uint64{
		"requests":      c.Requests.Load(),
		"allowed":       c.Allowed.Load(),
		"blocked":       c.Blocked.Load(),
		"tarpitted":     c.Tarpitted.Load(),
		"ban_hits":      c.BannedHits.Load(),
		"shadow_blocks": c.ShadowBlocks.Load(),
		"engine_errors": c.EngineErrors.Load(),
		"upstream_errs": c.UpstreamErrs.Load(),
	}
}

func (a *API) status(w http.ResponseWriter, _ *http.Request) {
	rs := a.Edge.Engine.Rules()
	rules := map[string]int{}
	for _, r := range rs.Rules {
		m := r.Meta()
		rules[m.Source+"/"+string(m.Mode)]++
	}
	writeJSON(w, http.StatusOK, Status{
		Uptime:    time.Since(a.Started).Round(time.Second).String(),
		Rules:     rules,
		Counters:  a.counters(),
		Clients:   a.Edge.Tracker.Len(),
		Bans:      len(a.Edge.Bans.List()),
		Dropped:   a.Edge.Events.Dropped.Load(),
		Threshold: rs.Thresholds,
	})
}

func (a *API) metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	for k, v := range a.counters() {
		fmt.Fprintf(w, "# TYPE tempeh_%s_total counter\ntempeh_%s_total %d\n", k, k, v)
	}
	fmt.Fprintf(w, "# TYPE tempeh_tracked_clients gauge\ntempeh_tracked_clients %d\n", a.Edge.Tracker.Len())
	for _, st := range a.Edge.Engine.Rules().Stats() {
		if st.Hits > 0 {
			fmt.Fprintf(w, "tempeh_rule_hits_total{rule=%q,source=%q,mode=%q} %d\n", st.ID, st.Source, st.Mode, st.Hits)
		}
	}
}

func (a *API) rules(w http.ResponseWriter, r *http.Request) {
	src := r.URL.Query().Get("source")
	var out []engine.RuleStat
	for _, st := range a.Edge.Engine.Rules().Stats() {
		if src == "" || st.Source == src {
			out = append(out, st)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ReloadResult is the response of POST /v1/reload.
type ReloadResult struct {
	Policies     int          `json:"policies"`
	Sigma        int          `json:"sigma"`
	SigmaSkipped int          `json:"sigma_skipped"`
	Errors       []string     `json:"errors,omitempty"`
	SigmaFailed  []sigmaIssue `json:"sigma_failed,omitempty"`
}

type sigmaIssue struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

func (a *API) reload(w http.ResponseWriter, _ *http.Request) {
	d, err := a.Reload()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res := ReloadResult{Policies: d.Policies, Sigma: len(d.Sigma.Loaded), SigmaSkipped: len(d.Sigma.Skipped)}
	for _, e := range d.PolicyErrors {
		res.Errors = append(res.Errors, e.Error())
	}
	for _, f := range d.Sigma.Failed {
		res.SigmaFailed = append(res.SigmaFailed, sigmaIssue{f.File, f.Reason})
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) listBans(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.Edge.Bans.List())
}

// BanRequest is the body of POST /v1/bans.
type BanRequest struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
	TTL    string `json:"ttl"` // Go duration, e.g. "1h"; empty: permanent
}

func (a *API) addBan(w http.ResponseWriter, r *http.Request) {
	var req BanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	var ttl time.Duration
	if req.TTL != "" {
		var err error
		if ttl, err = time.ParseDuration(req.TTL); err != nil || ttl < 0 {
			writeErr(w, http.StatusBadRequest, "invalid ttl")
			return
		}
	}
	ban, err := a.Edge.Bans.Add(req.Kind, req.Value, req.Reason, ttl)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, ban)
}

func (a *API) removeBan(w http.ResponseWriter, r *http.Request) {
	ok, err := a.Edge.Bans.Remove(r.PathValue("id"))
	switch {
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
	case !ok:
		writeErr(w, http.StatusNotFound, "no such ban")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// listEvents supports ?limit=, ?action= (allow|block|tarpit|shadow),
// ?ip= and ?rule=.
func (a *API) listEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 50
	}
	action, ip, rule := q.Get("action"), q.Get("ip"), q.Get("rule")
	filter := func(e *events.Event) bool {
		switch {
		case action == "shadow":
			if e.Decision.ShadowAction == e.Decision.Action {
				return false
			}
		case action != "" && string(e.Decision.Action) != action:
			return false
		}
		if ip != "" && e.Request.ClientIP != ip {
			return false
		}
		if rule != "" && !matched(e, rule) {
			return false
		}
		return true
	}
	writeJSON(w, http.StatusOK, a.Edge.Events.Recent(limit, filter))
}

func matched(e *events.Event, rule string) bool {
	for _, m := range e.Decision.Matches {
		if m.Rule == rule {
			return true
		}
	}
	for _, m := range e.ResponseMatches {
		if m.Rule == rule {
			return true
		}
	}
	return false
}

func (a *API) getEvent(w http.ResponseWriter, r *http.Request) {
	ev, ok := a.Edge.Events.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "event not in memory (it may be older than the ring buffer; check the event log file)")
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

func (a *API) client(w http.ResponseWriter, r *http.Request) {
	addr, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid ip")
		return
	}
	st, ok := a.Edge.Tracker.Lookup(addr)
	if !ok {
		writeErr(w, http.StatusNotFound, "client not tracked")
		return
	}
	writeJSON(w, http.StatusOK, st)
}
