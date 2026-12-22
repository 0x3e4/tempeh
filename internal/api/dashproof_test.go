package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
)

const dashSecret, dashNext = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"

// With dashboard.proxy_proof a request that did not come through the login
// proxy gets nothing: not the page, not its files, no change, and no role
// whatever its other headers say.
func TestDashboardProof(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "s")
	os.WriteFile(secret, []byte(dashSecret+"\n"+dashNext+"\n"), 0o600)
	e := setupWith(t, "dashboard: {proxy_proof: {secret_file: "+filepath.ToSlash(secret)+"}}\n")
	var buf syncBuffer
	e.a.Log = slog.New(slog.NewJSONHandler(&buf, nil))
	c := dashboardActions(t, e)
	with := func(vs ...string) func(*http.Request) {
		return func(r *http.Request) { r.Header["X-Dashboard-Proof"] = vs }
	}
	ban := `{"kind":"ip","value":"203.0.113.9","ttl":"1h"}`
	for name, edit := range map[string]func(*http.Request){
		"no secret":       nil,
		"empty":           with(""),
		"wrong":           with("0123456789abcdef0123456789abcdeX"),
		"a part of it":    with(dashSecret[:24]),
		"both in one":     with(dashSecret + ", " + dashNext),
		"twice":           with(dashSecret, dashSecret),
		"right and wrong": with("x", dashSecret),
		"underscores":     func(r *http.Request) { r.Header["X_Dashboard_Proof"] = []string{dashSecret} },
	} {
		for _, q := range [][3]string{{"GET", "/", ""}, {"GET", "/app.js", ""}, {"GET", "/docs/", ""}, {"GET", "/api/status", ""}, {"GET", "/api/stream", ""},
			{"GET", "/oauth/authorize", ""}, {"POST", "/api/bans", ban}} {
			// A stream let through by mistake ends, so the test says so.
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			code, body := c.do(q[0], q[1], q[2], func(r *http.Request) {
				*r = *r.WithContext(ctx)
				if edit != nil {
					edit(r)
				}
			})
			cancel()
			if code != http.StatusForbidden || !strings.Contains(body, "X-Dashboard-Proof") {
				t.Errorf("%s: %s %s: %d %.80s", name, q[0], q[1], code, body)
			}
			if strings.Contains(body, dashSecret[:8]) {
				t.Errorf("%s: the answer holds the secret", name)
			}
		}
	}
	if n := len(e.a.Edge.Bans.List()); n != 0 {
		t.Fatalf("%d bans", n)
	}
	recs := buf.lines()
	if len(recs) != 1 || !strings.Contains(recs[0]["msg"].(string), "login proxy") || recs[0]["stream"] != "audit" {
		t.Fatalf("one line a minute, on the audit stream: %v", recs)
	}
	if rec := fmt.Sprint(recs); strings.Contains(rec, dashSecret[:8]) || strings.Contains(rec, dashNext[:8]) {
		t.Fatalf("the log holds the secret: %s", rec)
	}
	for _, s := range []string{dashSecret, dashNext} { // the one in use and the next
		if code, body := c.do("GET", "/api/status", "", with(s)); code != 200 {
			t.Errorf("with a secret: %d %s", code, body)
		}
	}
	if code, body := c.do("POST", "/api/bans", ban, with(dashSecret)); code >= 300 || len(e.a.Edge.Bans.List()) != 1 {
		t.Errorf("a ban through the proxy: %d %s", code, body)
	}
	// The Host is checked all the same.
	if code, _ := c.do("GET", "/api/status", "", func(r *http.Request) { with(dashSecret)(r); r.Host = "evil.example" }); code != http.StatusMisdirectedRequest {
		t.Errorf("another host: %d", code)
	}
}

// auth: oidc starts with a restart, but a reload takes the rest of the
// section up, without the proof oidc has no use for. Until the restart
// nobody gets in on a header's word.
func TestDashboardShutUntilOIDCStarts(t *testing.T) {
	e := setup(t)
	c := dashboardActions(t, e)
	d := &e.a.Config().Dashboard
	d.GroupsHeader = "X-Groups"
	if code, _ := c.do("GET", "/api/status", "", nil); code != 200 {
		t.Fatalf("behind the login proxy: %d", code)
	}
	d.Auth = "oidc"
	for _, q := range [][3]string{{"GET", "/", ""}, {"GET", "/api/status", ""}, {"POST", "/api/bans", `{"kind":"ip","value":"203.0.113.9","ttl":"1h"}`}} {
		code, body := c.do(q[0], q[1], q[2], func(r *http.Request) { r.Header.Set("X-Groups", "admins") })
		if code != http.StatusServiceUnavailable || !strings.Contains(body, "restart") {
			t.Errorf("%s %s: %d %.80s", q[0], q[1], code, body)
		}
	}
	if n := len(e.a.Edge.Bans.List()); n != 0 {
		t.Fatalf("%d bans", n)
	}
	r := httptest.NewRequest("GET", "/api/stream", nil)
	if p, _ := e.a.identify(r); p.role != RoleNone { // the streams that are open
		t.Fatalf("role %v", p.role)
	}
}

// A secret changed by a reload ends the streams opened with the old one.
func TestDashboardProofEndsStreams(t *testing.T) {
	beat := liveBeat
	liveBeat = 20e6
	t.Cleanup(func() { liveBeat = beat })
	e := setup(t)
	var cur atomic.Pointer[config.Config]
	c := *e.a.Config()
	c.Dashboard.ProxyProof = config.DashboardProof{Header: "x-dashboard-proof", SecretFile: "s", Secrets: []string{dashSecret}}
	cur.Store(&c)
	e.a.Config = cur.Load
	srv := httptest.NewServer(e.a.DashboardHandler())
	t.Cleanup(srv.Close)
	_, events := streamOf(t, srv, http.Header{"X-Dashboard-Proof": {dashSecret}})
	next(t, events, "ready")
	n := c
	n.Dashboard.ProxyProof.Secrets = []string{dashNext}
	cur.Store(&n)
	next(t, events, "signed-out")
}
