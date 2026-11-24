package api

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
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
	tags := staticTags(static)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r) // no directory listings
			return
		}
		if r.URL.Path == "/" {
			a.serveIndex(w, r)
			return
		}
		// The styles, scripts, fonts and images hold no data: a browser
		// keeps them and asks whether they changed (a 304 of a few bytes),
		// so every sign-in page and the dashboard wear their styles at once.
		// Fetched afresh each time, they came after the page, and Firefox
		// showed it bare meanwhile, a blue link on white.
		if tag, ok := tags[strings.TrimPrefix(r.URL.Path, "/")]; ok {
			w.Header().Set("Cache-Control", "no-cache, no-transform")
			w.Header().Set("ETag", tag)
		}
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /api/status", a.status)
	mux.HandleFunc("GET /api/stream", a.stream) // what changed, as it changes (live.go)
	mux.HandleFunc("GET /api/stats", a.stats)
	mux.HandleFunc("GET /api/rules", a.rules)
	mux.HandleFunc("GET /api/rules/{id}/source", a.ruleSource)
	mux.HandleFunc("GET /api/bans", a.listBans)
	mux.HandleFunc("GET /api/events", a.listEvents)
	mux.HandleFunc("GET /api/anomalies", a.listAnomalies)
	mux.HandleFunc("GET /api/anomalies/{id}", a.getAnomaly)
	mux.HandleFunc("GET /api/patterns", a.listPatterns)
	mux.HandleFunc("GET /api/tls/names", a.tlsNames)
	mux.HandleFunc("GET /api/events/summary", a.eventSummary)
	mux.HandleFunc("GET /api/events/history", a.eventHistory)
	mux.HandleFunc("GET /api/events/{id}", a.getEvent)
	mux.HandleFunc("GET /api/events/{id}/trace", a.eventTrace)
	mux.HandleFunc("GET /api/swarms", a.swarms)
	mux.HandleFunc("GET /api/costs", a.costs)
	mux.HandleFunc("GET /api/logins", a.logins)
	mux.HandleFunc("GET /api/openapi", a.openapis)
	mux.HandleFunc("GET /api/openapi/endpoints", a.apiEndpoints)
	mux.HandleFunc("GET /api/openapi/draft", a.apiDraft)
	mux.HandleFunc("GET /api/pages", a.pages)
	mux.HandleFunc("GET /api/pages/preview", a.pagePreview)
	// The POSTs change nothing: one evaluates a rule or a pasted request
	// without loading anything, the other renders a draft of the pages.
	mux.HandleFunc("POST /api/rules/test", a.rulesTest)
	mux.HandleFunc("POST /api/pages/preview", a.pagePreview)
	a.dashboardActions(mux)
	signIn := http.NewServeMux()
	if a.Auth != nil {
		a.authRoutes(signIn)
	}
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
		if a.Auth != nil && strings.HasPrefix(r.URL.Path, "/auth/") {
			signIn.ServeHTTP(w, r)
			return
		}
		p, signedIn := a.identify(r)
		if r.URL.Path == "/oauth/authorize" { // an MCP client asks: mcpconsent.go
			a.oauthAuthorize(w, r, p, signedIn)
			return
		}
		docs := r.URL.Path == "/docs" || strings.HasPrefix(r.URL.Path, "/docs/") // the documentation (docs.go), for those signed in
		page := r.URL.Path == "/" || r.URL.Path == "/index.html" || docs
		switch {
		case !signedIn && strings.HasPrefix(r.URL.Path, "/api/"):
			writeErr(w, http.StatusUnauthorized, "sign in first")
			return
		case !signedIn && !page:
			// The script, styles, fonts and images hold no data, and the
			// sign-in pages wear them.
			mux.ServeHTTP(w, r)
			return
		case !signedIn:
			// Relative, so a path in front of the dashboard stays.
			a.signInPage(w, r, strings.Repeat("../", strings.Count(r.URL.Path, "/")-1))
			return
		case p.role == RoleNone && a.Auth != nil:
			a.authPageAt(w, r, http.StatusForbidden, strings.Repeat("../", strings.Count(r.URL.Path, "/")-1),
				en("No access"), en("You are signed in as {user}, but no role in dashboard.roles names you or one of your groups."), "user", p.user)
			return
		case p.role == RoleNone:
			http.Error(w, "no role in dashboard.roles names you or one of your groups", http.StatusForbidden)
			return
		}
		if docs {
			a.serveDocs(w, r)
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), whoKey{}, p)))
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
// DashboardHost reports whether host is one the dashboard is served under
// (dashboard.hosts), for requests tempeh forwards there itself.
func DashboardHost(cfg *config.Config, host string) bool {
	return cfg != nil && len(cfg.Dashboard.Hosts) > 0 && hostAllowed(host, cfg.Dashboard.Hosts)
}

func hostAllowed(host string, hosts []string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	return slices.ContainsFunc(hosts, func(h string) bool { return strings.EqualFold(h, host) })
}

// staticTags is an ETag per embedded file of the dashboard, from its
// content: the same on every worker of a version, another when the file
// changes. index.html is left out: it is served as a page, never stored.
func staticTags(static fs.FS) map[string]string {
	tags := map[string]string{}
	_ = fs.WalkDir(static, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == "index.html" {
			return nil
		}
		data, err := fs.ReadFile(static, p)
		if err != nil {
			return nil
		}
		sum := sha256.Sum256(data)
		tags[p] = `"` + hex.EncodeToString(sum[:12]) + `"`
		return nil
	})
	return tags
}
