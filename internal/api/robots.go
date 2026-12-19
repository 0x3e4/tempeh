package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
)

// RobotsReport is GET /v1/robots: the robots.txt tempeh answers itself
// (robots.hosts, docs "Your own robots.txt lines").
type RobotsReport struct {
	// Enabled: robots.enabled, the bots held to each host's file.
	Enabled bool         `json:"enabled"`
	Hosts   []RobotsHost `json:"hosts"`
	// Served are the hosts tempeh serves (hosts), to pick one by.
	Served []string `json:"served"`
}

// RobotsHost is an entry of robots.hosts.
type RobotsHost struct {
	Host string `json:"host"`
	config.RobotsHost
}

// RobotsSettings is the body of PUT /v1/robots and of POST
// /v1/robots/preview: a host's entry. For a preview, mode off (or none)
// shows the upstream's file as it goes out without one.
type RobotsSettings struct {
	Host string `json:"host"`
	Mode string `json:"mode"`
	Text string `json:"text"`
}

// RobotsViewDoc is GET /v1/robots/{host} and POST /v1/robots/preview: the
// upstream's own file, and what tempeh answers with the entry.
type RobotsViewDoc struct {
	Host     string             `json:"host"`
	Entry    *config.RobotsHost `json:"entry"` // null: none
	Upstream struct {
		Status int    `json:"status"` // 0: no answer
		Body   string `json:"body"`
		Error  string `json:"error,omitempty"`
	} `json:"upstream"`
	Served *struct {
		Status int    `json:"status"` // 503: the upstream's file unread
		Body   string `json:"body"`
		Cut    bool   `json:"cut,omitempty"`
	} `json:"served"` // null without an entry
}

// robotsHosts are robots.hosts, normalized and sorted, \n line ends.
func robotsHosts(cfg *config.Config) []RobotsHost {
	out := []RobotsHost{}
	for h, e := range cfg.Robots.Hosts {
		n, ok := config.HostPattern(h)
		if !ok {
			continue
		}
		e.Text = config.RobotsLines(e.Text)
		out = append(out, RobotsHost{Host: n, RobotsHost: e})
	}
	slices.SortFunc(out, func(a, b RobotsHost) int { return strings.Compare(a.Host, b.Host) })
	return out
}

// robotsReport answers GET /v1/robots.
func (a *API) robotsReport(w http.ResponseWriter, _ *http.Request) {
	cfg := a.Config()
	rep := RobotsReport{Enabled: cfg.Robots.Enabled, Hosts: robotsHosts(cfg), Served: []string{}}
	if a.Edge != nil {
		cfgHosts, added := a.Edge.HostsList()
		for _, h := range append(slices.Clone(cfgHosts), added...) {
			if !slices.Contains(rep.Served, h) {
				rep.Served = append(rep.Served, h)
			}
		}
		slices.Sort(rep.Served)
	}
	writeJSON(w, http.StatusOK, rep)
}

// robotsTarget is the host a view reads: a name tempeh serves, not a
// *.domain (whose hosts may each answer their own).
func (a *API) robotsTarget(w http.ResponseWriter, s string) (string, bool) {
	p, ok := config.HostPattern(s)
	switch {
	case !ok || strings.HasPrefix(p, "*"):
		writeErr(w, http.StatusBadRequest, "host: a host name or an address")
		return "", false
	case a.Edge == nil:
		writeErr(w, http.StatusServiceUnavailable, "no proxy in this process to read robots.txt through")
		return "", false
	case !a.Edge.Serves(p):
		writeErr(w, http.StatusNotFound, p+" is not a host tempeh serves")
		return "", false
	}
	return p, true
}

// viewRobots answers a view of host with entry (nil: the one in effect;
// none: no entry, the upstream's file as it goes out without one).
func (a *API) viewRobots(w http.ResponseWriter, r *http.Request, host string, entry *config.RobotsHost, none bool) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	v := a.Edge.ViewRobots(ctx, host, entry)
	if none {
		v.Entry, v.Served = nil, nil
	}
	doc := RobotsViewDoc{Host: v.Host, Entry: v.Entry}
	doc.Upstream.Status, doc.Upstream.Body, doc.Upstream.Error = v.Upstream.Status, string(v.Upstream.Body), v.Upstream.Error
	if v.Served != nil {
		doc.Served = &struct {
			Status int    `json:"status"`
			Body   string `json:"body"`
			Cut    bool   `json:"cut,omitempty"`
		}{v.Served.Status, string(v.Served.Body), v.Served.Cut}
	}
	writeJSON(w, http.StatusOK, doc)
}

// robotsView answers GET /v1/robots/{host}: the upstream's robots.txt of
// host, read now, and what tempeh answers in its place.
func (a *API) robotsView(w http.ResponseWriter, r *http.Request) {
	host, ok := a.robotsTarget(w, r.PathValue("host"))
	if !ok {
		return
	}
	a.viewRobots(w, r, host, nil, false)
}

// readRobotsSettings decodes the body of PUT /v1/robots and its preview.
func readRobotsSettings(w http.ResponseWriter, r *http.Request) (RobotsSettings, bool) {
	var req RobotsSettings
	// Each byte of the text may take two in JSON (\n): room for that.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 3*config.MaxRobotsText))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return req, false
	}
	return req, true
}

// previewRobots answers POST /v1/robots/preview: what tempeh would answer
// for a host with the entry given, nothing changed.
func (a *API) previewRobots(w http.ResponseWriter, r *http.Request) {
	req, ok := readRobotsSettings(w, r)
	if !ok {
		return
	}
	host, ok := a.robotsTarget(w, req.Host)
	if !ok {
		return
	}
	if req.Mode == "" || req.Mode == "off" {
		a.viewRobots(w, r, host, nil, true)
		return
	}
	e := config.RobotsHost{Mode: req.Mode, Text: req.Text}
	if err := config.CheckRobotsHost(e); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.viewRobots(w, r, host, &e, false)
}

// robotsWritable answers the request and reports false when tempeh.yaml
// is not written here.
func (a *API) robotsWritable(w http.ResponseWriter) bool {
	yes, handled := a.toFile(w)
	switch {
	case handled:
		return false
	case !yes:
		writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change robots.hosts there")
		return false
	}
	return true
}

// setRobots writes a host's entry of robots.hosts into tempeh.yaml and
// reloads: every worker with cluster.redis.
func (a *API) setRobots(w http.ResponseWriter, r *http.Request) {
	req, ok := readRobotsSettings(w, r)
	if !ok {
		return
	}
	p, ok := config.HostPattern(req.Host)
	if !ok || p == "*" {
		writeErr(w, http.StatusBadRequest, "host: a host name, an address or *.domain")
		return
	}
	e := config.RobotsHost{Mode: req.Mode, Text: config.RobotsLines(req.Text)}
	if err := config.CheckRobotsHost(e); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	was, had := config.RobotsHost{}, false
	for _, h := range robotsHosts(a.Config()) {
		if h.Host == p {
			was, had = h.RobotsHost, true
		}
	}
	note(r, "host", p, "mode", e.Mode, "lines", robotsLineCount(e.Text))
	if had {
		note(r, "before", fmt.Sprintf("%s, %d lines", was.Mode, robotsLineCount(was.Text)))
	}
	if had && was == e {
		a.robotsReport(w, r)
		return
	}
	op := ConfigOp{Set: []string{"robots", "hosts", p}, KeyHost: true, Shape: ShapeRobotsHost, Value: e}
	if !a.robotsWritable(w) || !a.inFile(w, r, op) {
		return
	}
	a.robotsReport(w, r)
}

// robotsLineCount counts the lines of text, for the audit record.
func robotsLineCount(text string) int {
	if text = strings.TrimRight(text, "\n"); text == "" {
		return 0
	}
	return strings.Count(text, "\n") + 1
}

// removeRobots takes a host's entry out of robots.hosts: the upstream's
// file goes out as it is again.
func (a *API) removeRobots(w http.ResponseWriter, r *http.Request) {
	p, ok := config.HostPattern(r.PathValue("host"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "host: a host name, an address or *.domain")
		return
	}
	note(r, "host", p)
	hosts := robotsHosts(a.Config())
	if !slices.ContainsFunc(hosts, func(h RobotsHost) bool { return h.Host == p }) {
		writeErr(w, http.StatusNotFound, "robots.hosts has no entry for "+p)
		return
	}
	op := ConfigOp{Delete: []string{"robots", "hosts", p}, KeyHost: true}
	if len(hosts) == 1 {
		op = ConfigOp{Delete: []string{"robots", "hosts"}} // the last: no empty hosts: {} left behind
	}
	if !a.robotsWritable(w) || !a.inFile(w, r, op) {
		return
	}
	a.robotsReport(w, r)
}
