package api

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed dashboard
var dashboardFiles embed.FS

const dashboardCSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// DashboardHandler serves the read-only web dashboard: the embedded page
// and the endpoints it reads, under /api/ and without a token. Nothing it
// serves can change state (the rule tester only evaluates), but it shows
// client addresses and request paths, so it must only be reachable through
// an authenticating proxy.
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
	mux.HandleFunc("GET /api/bans", a.listBans)
	mux.HandleFunc("GET /api/events", a.listEvents)
	mux.HandleFunc("GET /api/events/{id}", a.getEvent)
	// Evaluates a rule or a pasted request without loading or changing
	// anything; the only POST.
	mux.HandleFunc("POST /api/rules/test", a.rulesTest)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", dashboardCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}
