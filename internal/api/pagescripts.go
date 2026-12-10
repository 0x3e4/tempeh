package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/0x3e4/tempeh/internal/pagescripts"
	"github.com/0x3e4/tempeh/internal/stats"
)

// PageScriptsReport is GET /v1/pagescripts: whether tempeh asks browsers
// what the sites' pages load (page_scripts), and each host's inventory,
// the new origins first. The origins, pages and addresses are the
// browsers' word: anyone can send a report.
type PageScriptsReport struct {
	Enabled bool                  `json:"enabled"`
	Hosts   []string              `json:"hosts"` // page_scripts.hosts; empty: every host served
	Sample  int                   `json:"sample"`
	Learn   string                `json:"learn"`
	Confirm int                   `json:"confirm"`
	Sites   []pagescripts.Summary `json:"sites"`
}

func (a *API) pageScriptsReport(w http.ResponseWriter, r *http.Request) {
	if a.scriptsOff(w) {
		return
	}
	cfg := a.Config()
	o := cfg.PageScripts
	rep := PageScriptsReport{Enabled: o.Enabled, Hosts: o.Hosts, Sample: o.Sample, Learn: o.Learn.String(), Confirm: o.Confirm, Sites: []pagescripts.Summary{}}
	if rep.Hosts == nil {
		rep.Hosts = []string{}
	}
	if a.Edge != nil && a.Edge.PageScripts != nil {
		rep.Sites = a.Edge.PageScripts.Summaries(time.Now())
	}
	writeJSON(w, http.StatusOK, rep)
}

// KnownOrigin is POST /v1/pagescripts/known: an origin a site's pages
// load is the site's, and no longer new.
type KnownOrigin struct {
	Host   string `json:"host"`
	Kind   string `json:"kind"` // script or connect
	Origin string `json:"origin"`
}

func (a *API) knownOrigin(w http.ResponseWriter, r *http.Request) {
	if a.scriptsOff(w) {
		return
	}
	var req KnownOrigin
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	host := stats.Host(req.Host)
	if host == "" || req.Kind != pagescripts.Script && req.Kind != pagescripts.Connect || req.Origin == "" {
		writeErr(w, http.StatusBadRequest, "host, kind (script or connect) and origin, as the inventory lists them")
		return
	}
	note(r, "host", host)
	note(r, "origin", req.Kind+" "+req.Origin)
	if a.Edge == nil || a.Edge.PageScripts == nil || !a.Edge.PageScripts.Confirm(host, req.Kind, req.Origin, a.actor(r), time.Now()) {
		writeErr(w, http.StatusNotFound, "the inventory has no such origin for this host")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ForgetOrigins is POST /v1/pagescripts/forget: an origin dropped from a
// host's inventory (host, kind and origin), or every origin of the host
// no one marked known (host alone), on every worker. Reported again, an
// origin comes back as new.
type ForgetOrigins struct {
	Host   string `json:"host"`
	Kind   string `json:"kind,omitempty"`
	Origin string `json:"origin,omitempty"`
}

// ForgotOrigins is what it dropped.
type ForgotOrigins struct {
	Forgotten int `json:"forgotten"`
}

func (a *API) forgetOrigins(w http.ResponseWriter, r *http.Request) {
	if a.scriptsOff(w) {
		return
	}
	var req ForgetOrigins
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	host := stats.Host(req.Host)
	one := req.Kind != "" || req.Origin != ""
	if host == "" || one && (req.Kind != pagescripts.Script && req.Kind != pagescripts.Connect || req.Origin == "") {
		writeErr(w, http.StatusBadRequest, "host, and kind (script or connect) and origin as the inventory lists them for one origin")
		return
	}
	note(r, "host", host)
	if a.Edge == nil || a.Edge.PageScripts == nil {
		writeErr(w, http.StatusNotFound, "the inventory has no such host")
		return
	}
	ps, now := a.Edge.PageScripts, time.Now()
	if one {
		note(r, "origin", req.Kind+" "+req.Origin)
		if !ps.Forget(host, req.Kind, req.Origin, now) {
			writeErr(w, http.StatusNotFound, "the inventory has no such origin for this host")
			return
		}
		writeJSON(w, http.StatusOK, ForgotOrigins{Forgotten: 1})
		return
	}
	ok, n := ps.ForgetHost(host, now)
	if !ok {
		writeErr(w, http.StatusNotFound, "the inventory has no such host")
		return
	}
	note(r, "forgotten", n)
	writeJSON(w, http.StatusOK, ForgotOrigins{Forgotten: n})
}
