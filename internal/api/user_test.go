package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/0x3e4/tempeh/internal/state"
)

// Who acts on the dashboard: the user the login proxy names, else
// dashboard.default_user, also when the proxy names nobody.
func TestDashboardUser(t *testing.T) {
	e := setup(t)
	e.a.Edge.Bypass, _ = state.NewBypasses("")
	c := dashboardActions(t, e)
	by := func(edit func(*http.Request)) string {
		t.Helper()
		if code, body := c.do("POST", "/api/bypass", `{"host":"shop.example.com","ttl":"1m"}`, edit); code != 201 {
			t.Fatalf("bypass: %d %s", code, body)
		}
		return e.a.Edge.Bypass.List()[0].By
	}
	if got := by(nil); got != "bob" {
		t.Errorf("named by the proxy: %q", got)
	}
	if got := by(func(r *http.Request) { r.Header.Del("X-authentik-username") }); got != "dashboard" {
		t.Errorf("the proxy named nobody: %q", got)
	}
	e.a.Config().Dashboard.UserHeader = ""
	e.a.Config().Dashboard.DefaultUser = "ops"
	if got := by(nil); got != "ops" {
		t.Errorf("no header named: %q", got)
	}

	// /api/actions says when the name is the default one, so the page shows
	// it as a label and not as a person
	unnamed := func(edit func(*http.Request)) any {
		t.Helper()
		_, body := c.do("GET", "/api/actions", "", edit)
		var got map[string]any
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("actions: %v %s", err, body)
		}
		return got["unnamed"]
	}
	if got := unnamed(nil); got != true {
		t.Errorf("no header configured: unnamed %v", got)
	}
	e.a.Config().Dashboard.UserHeader = "X-authentik-username"
	if got := unnamed(nil); got != false {
		t.Errorf("named by the proxy: unnamed %v", got)
	}
	if got := unnamed(func(r *http.Request) { r.Header.Set("X-authentik-username", "  ") }); got != true {
		t.Errorf("a blank name: unnamed %v", got)
	}
}

// Without dashboard.hosts, only an address or localhost is answered: a page
// whose name was pointed at the dashboard sends its own.
func TestDashboardRebinding(t *testing.T) {
	e := setup(t)
	e.a.Config().Dashboard.Hosts = nil
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	c := actionClient{t, srv.URL}
	for host, want := range map[string]int{
		"evil.example":      http.StatusMisdirectedRequest,
		"evil.example:9100": http.StatusMisdirectedRequest,
		"127.0.0.1:9100":    http.StatusOK,
		"[::1]:9100":        http.StatusOK,
		"localhost:9100":    http.StatusOK,
		"LOCALHOST.":        http.StatusOK,
	} {
		if code, _ := c.do("GET", "/api/status", "", func(r *http.Request) { r.Host = host }); code != want {
			t.Errorf("Host %s: %d, want %d", host, code, want)
		}
	}
}
