package api

import (
	"net/http"
	"time"

	"github.com/0x3e4/tempeh/internal/nel"
)

// NELReport is GET /v1/nel: whether tempeh asks browsers for network
// error reports (nel), and what the reports of the last 24 hours say.
// Reports are the browsers' word: anyone can send one.
type NELReport struct {
	Enabled bool        `json:"enabled"`
	Hosts   []string    `json:"hosts"` // nel.hosts; empty: every host served
	MaxAge  string      `json:"max_age"`
	Summary nel.Summary `json:"summary"`
}

func (a *API) nelReport(w http.ResponseWriter, r *http.Request) {
	cfg := a.Config()
	rep := NELReport{Enabled: cfg.NEL.Enabled, Hosts: cfg.NEL.Hosts, MaxAge: cfg.NEL.MaxAge.String(),
		Summary: nel.Summary{Counts: []nel.Count{}, Latest: []nel.Entry{}}}
	if rep.Hosts == nil {
		rep.Hosts = []string{}
	}
	if a.Edge != nil && a.Edge.NEL != nil {
		rep.Summary = a.Edge.NEL.Summarize(r.Context(), time.Now())
	}
	writeJSON(w, http.StatusOK, rep)
}
