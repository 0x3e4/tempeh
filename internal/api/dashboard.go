package api

import (
	"embed"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

//go:embed dashboard
var dashboardFiles embed.FS

const dashboardCSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; " +
	"connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// DashboardHandler serves the web dashboard: the embedded page and the
// endpoints it reads, under /api/ and without a token. It shows client
// addresses and request paths, so it must only be reachable through an
// authenticating proxy. Nothing it serves changes state (the rule tester only
// evaluates) unless dashboard.actions lets it; see dashboardAction.
func (a *API) DashboardHandler() http.Handler {
	static, err := fs.Sub(dashboardFiles, "dashboard")
	if err != nil {
		panic(err)
	}
	files := http.FileServerFS(static)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r) // no directory listings
			return
		}
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /api/status", a.status)
	mux.HandleFunc("GET /api/stats", a.stats)
	mux.HandleFunc("GET /api/rules", a.rules)
	mux.HandleFunc("GET /api/rules/{id}/source", a.ruleSource)
	mux.HandleFunc("GET /api/bans", a.listBans)
	mux.HandleFunc("GET /api/events", a.listEvents)
	mux.HandleFunc("GET /api/events/summary", a.eventSummary)
	mux.HandleFunc("GET /api/events/{id}", a.getEvent)
	mux.HandleFunc("GET /api/events/{id}/trace", a.eventTrace)
	mux.HandleFunc("GET /api/swarms", a.swarms)
	mux.HandleFunc("GET /api/costs", a.costs)
	mux.HandleFunc("GET /api/logins", a.logins)
	mux.HandleFunc("GET /api/pages", a.pages)
	mux.HandleFunc("GET /api/pages/preview", a.pagePreview)
	// The POSTs change nothing: one evaluates a rule or a pasted request
	// without loading anything, the other renders a draft of the pages.
	mux.HandleFunc("POST /api/rules/test", a.rulesTest)
	mux.HandleFunc("POST /api/pages/preview", a.pagePreview)
	a.dashboardActions(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A page on another site whose name was pointed at the dashboard
		// (DNS rebinding) sends its own name as Host. Without
		// dashboard.hosts, only an address or localhost is answered: the
		// dashboard opened through an SSH tunnel or by its address.
		if hosts := a.Config().Dashboard.Hosts; len(hosts) > 0 && !hostAllowed(r.Host, hosts) || len(hosts) == 0 && !localName(r.Host) {
			http.Error(w, "unknown host: dashboard.hosts names the hosts the dashboard is opened under", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", dashboardCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store, no-transform") // no-transform: a CDN injects no scripts the CSP would refuse
		mux.ServeHTTP(w, r)
	})
}

// localName reports whether a Host header is an address or localhost,
// which no other site's page can send.
func localName(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), "localhost")
}

// hostAllowed reports whether the Host header names one of the hosts,
// ignoring case and port.
func hostAllowed(host string, hosts []string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	return slices.ContainsFunc(hosts, func(h string) bool { return strings.EqualFold(h, host) })
}
