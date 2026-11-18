package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
)

// An MCP client's sign-in waits for the dashboard's own OIDC sign-in and
// goes on to the consent page after it.
func TestMCPOIDCResume(t *testing.T) {
	e := setupMCP(t)
	f := newTestIdP(t)
	cfg := *e.cfg.Load()
	d := &cfg.Dashboard
	d.Auth, d.UserHeader = "oidc", ""
	d.OIDC = config.OIDC{Issuer: f.srv.URL, ClientID: "tempeh", RedirectURL: "https://dash.example.com/auth/callback",
		Scopes: []string{"openid"}, Session: time.Hour}
	e.cfg.Store(&cfg)
	e.a.Auth = NewDashboardAuth(d.OIDC, f.srv.Client())
	e.a.Auth.SetKey([]byte("test key"))
	e.dash.Close()
	e.dash = httptest.NewServer(e.a.DashboardHandler()) // the sign-in routes are added when the handler is made
	t.Cleanup(e.dash.Close)
	f.claims = func(nonce string) map[string]any {
		return map[string]any{"iss": f.srv.URL, "aud": "tempeh", "sub": "u-1", "nonce": nonce, "exp": time.Now().Add(time.Hour).Unix(),
			"preferred_username": "carol", "groups": []string{"ops"}}
	}
	clientID := e.register("https://app.example.com/cb")
	q := authorizeQuery(clientID, "https://app.example.com/cb", "tempeh:read")

	jar := map[string]*http.Cookie{}
	get := func(target string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", e.dash.URL+target, nil)
		req.Host = "dash.example.com"
		for _, c := range jar {
			req.AddCookie(c)
		}
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		resp.Body = io.NopCloser(strings.NewReader(string(body)))
		for _, c := range resp.Cookies() {
			if c.MaxAge < 0 {
				delete(jar, c.Name)
			} else {
				jar[c.Name] = c
			}
		}
		return resp
	}

	r := get("/oauth/authorize?" + q.Encode())
	if r.StatusCode != http.StatusSeeOther || jar[mcpNextCookie] == nil {
		t.Fatalf("authorize without a sign-in: %d, cookies %v", r.StatusCode, r.Cookies())
	}
	r = get("/auth/login")
	to, _ := url.Parse(r.Header.Get("Location"))
	f.nonce = to.Query().Get("nonce")
	r = get("/auth/callback?code=c&state=" + url.QueryEscape(to.Query().Get("state")))
	if want := "../oauth/authorize?" + q.Encode(); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != want {
		t.Fatalf("callback: %d %q, want %q", r.StatusCode, r.Header.Get("Location"), want)
	}
	if jar[mcpNextCookie] != nil {
		t.Fatal("the waiting request's cookie stays")
	}
	r = get("/oauth/authorize?" + q.Encode())
	page, _ := io.ReadAll(r.Body)
	if r.StatusCode != http.StatusOK || !consentRe.Match(page) {
		t.Fatalf("consent page after the sign-in: %d %s", r.StatusCode, page)
	}

	// A client refused while signed in: the page says why and leads back to
	// the dashboard, not into another sign-in.
	r = get("/oauth/authorize?" + authorizeQuery(clientID, "https://evil.example.com/cb", "tempeh:read").Encode())
	page, _ = io.ReadAll(r.Body)
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(page), "Open the dashboard") ||
		strings.Contains(string(page), "auth/login") || strings.Contains(string(page), "not signed in") {
		t.Fatalf("refused while signed in: %d %s", r.StatusCode, page)
	}
}
