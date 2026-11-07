package api

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/state"
)

func TestRoleFor(t *testing.T) {
	roles := config.Roles{Admin: []string{"tempeh-admins", "root@example.com"}, Operator: []string{"SOC"}}
	for _, c := range []struct {
		roles config.Roles
		auth  string
		names []string
		want  Role
	}{
		{config.Roles{}, "proxy", nil, RoleAdmin}, // as dashboard.actions always was
		{config.Roles{}, "oidc", []string{"anyone"}, RoleViewer},
		{roles, "proxy", []string{"soc"}, RoleOperator}, // without case
		{roles, "oidc", []string{"soc", "tempeh-admins"}, RoleAdmin},
		{roles, "oidc", []string{"ROOT@example.com"}, RoleAdmin},
		{roles, "oidc", []string{"staff"}, RoleViewer}, // no viewer list: everyone in reads
		{config.Roles{Admin: []string{"a"}, Viewer: []string{"staff"}}, "oidc", []string{"guest"}, RoleNone},
		{config.Roles{Admin: []string{"a"}, Viewer: []string{"staff"}}, "oidc", []string{"staff"}, RoleViewer},
	} {
		if got := roleFor(c.roles, c.auth, c.names); got != c.want {
			t.Errorf("%+v %s %v: %s, want %s", c.roles, c.auth, c.names, got, c.want)
		}
	}
	if g := splitGroups([]string{"tempeh-admins|staff", " soc, ops "}); strings.Join(g, ";") != "tempeh-admins;staff;soc;ops" {
		t.Errorf("groups %q", g)
	}
}

// Behind a login proxy, its groups header gives the role: a viewer reads,
// an operator bypasses but adds no rules, an admin adds them.
func TestProxyRoles(t *testing.T) {
	e := setup(t)
	e.a.Edge.Bypass, _ = state.NewBypasses("")
	c := dashboardActions(t, e)
	d := &e.a.Config().Dashboard
	d.GroupsHeader = "X-authentik-groups"
	d.Roles = config.Roles{Admin: []string{"tempeh-admins"}, Operator: []string{"soc"}, Viewer: []string{"staff"}}
	as := func(groups string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("X-authentik-groups", groups) }
	}
	bypass, rule := `{"host":"shop.example.com","ttl":"1m"}`, `{"source":"id: x\nwhen: false\n"}`
	for _, s := range []struct {
		groups, method, path, body string
		want                       int
	}{
		{"guest", "GET", "/api/status", "", 403},
		{"staff", "GET", "/api/status", "", 200},
		{"staff", "POST", "/api/bypass", bypass, 403},
		{"soc|staff", "POST", "/api/bypass", bypass, 201},
		{"soc", "POST", "/api/policies", rule, 403},
		{"tempeh-admins", "DELETE", "/api/bypass/shop.example.com", "", 204},
	} {
		if code, body := c.do(s.method, s.path, s.body, as(s.groups)); code != s.want {
			t.Errorf("%s %s %s: %d %s, want %d", s.groups, s.method, s.path, code, body, s.want)
		}
	}
	_, body := c.do("GET", "/api/actions", "", as("soc"))
	var got map[string]any
	json.Unmarshal([]byte(body), &got)
	if got["enabled"] != true || got["admin"] != false || got["role"] != "operator" || got["user"] != "bob" {
		t.Errorf("actions for an operator: %s", body)
	}
}

// idp is a minimal OpenID Connect provider: discovery, one RSA key, and a
// token endpoint that signs the claims claims() returns.
type idp struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	claims func(nonce string) map[string]any
	nonce  string // of the last authorization request
}

func newTestIdP(t *testing.T) *idp {
	f := &idp{}
	f.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	b64 := base64.RawURLEncoding.EncodeToString
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/keys"})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k", "alg": "RS256",
			"n": b64(f.key.N.Bytes()), "e": b64(big.NewInt(int64(f.key.E)).Bytes())}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		enc := func(v any) string { b, _ := json.Marshal(v); return b64(b) }
		signed := enc(map[string]string{"alg": "RS256", "kid": "k"}) + "." + enc(f.claims(f.nonce))
		sum := sha256.Sum256([]byte(signed))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
		json.NewEncoder(w).Encode(map[string]string{"id_token": signed + "." + b64(sig)})
	})
	return f
}

func TestOIDCSignIn(t *testing.T) {
	e := setup(t)
	e.a.Edge.Bypass, _ = state.NewBypasses("")
	f := newTestIdP(t)
	d := &e.a.Config().Dashboard
	d.Hosts, d.Actions, d.Auth = []string{dashHost}, true, "oidc"
	d.Roles = config.Roles{Operator: []string{"soc"}}
	d.OIDC = config.OIDC{Issuer: f.srv.URL, ClientID: "tempeh", RedirectURL: "https://" + dashHost + "/auth/callback",
		Scopes: []string{"openid"}, Session: time.Hour}
	e.a.Auth = NewDashboardAuth(d.OIDC, f.srv.Client())
	e.a.Auth.SetKey([]byte("test key"))
	f.claims = func(nonce string) map[string]any {
		return map[string]any{"iss": f.srv.URL, "aud": "tempeh", "sub": "u-1", "nonce": nonce, "exp": time.Now().Add(time.Hour).Unix(),
			"preferred_username": "carol", "groups": []string{"soc", "unrelated"}}
	}
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string, cookies ...*http.Cookie) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Host = dashHost
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}

	// Without a sign-in: the page sends to the sign-in, the API says 401,
	// the styles still load (the sign-in pages wear them).
	if r := get("/"); r.StatusCode != 302 || r.Header.Get("Location") != "auth/login" {
		t.Fatalf("page: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := get("/api/status"); r.StatusCode != 401 {
		t.Fatalf("api: %d", r.StatusCode)
	}
	if r := get("/app.css"); r.StatusCode != 200 {
		t.Fatalf("styles: %d", r.StatusCode)
	}

	// The sign-in: to the provider with state and nonce, back with a code.
	r := get("/auth/login")
	to, _ := url.Parse(r.Header.Get("Location"))
	if r.StatusCode != 302 || !strings.HasPrefix(to.String(), f.srv.URL+"/authorize?") || to.Query().Get("redirect_uri") != d.OIDC.RedirectURL {
		t.Fatalf("login: %d %s", r.StatusCode, to)
	}
	start := r.Cookies()[0]
	if start.Name != startCookie || start.Path != "/auth/" || !start.HttpOnly || !start.Secure || start.SameSite != http.SameSiteLaxMode {
		t.Fatalf("start cookie %+v", start)
	}
	f.nonce = to.Query().Get("nonce")
	state := to.Query().Get("state")
	if r := get("/auth/callback?code=c&state=forged", start); r.StatusCode != 400 {
		t.Fatalf("forged state: %d", r.StatusCode)
	}
	if r := get("/auth/callback?code=c&state=" + state); r.StatusCode != 400 {
		t.Fatalf("no start cookie (another browser): %d", r.StatusCode)
	}
	r = get("/auth/callback?code=c&state="+state, start)
	if r.StatusCode != 303 || r.Header.Get("Location") != "../" {
		t.Fatalf("callback: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	var sess *http.Cookie
	for _, c := range r.Cookies() {
		if c.Name == sessionCookie {
			sess = c
		}
	}
	if sess == nil || sess.Path != "/" || sess.MaxAge != 3600 {
		t.Fatalf("session cookie %+v", r.Cookies())
	}

	// Signed in as an operator: may bypass, may not add rules.
	c := actionClient{t, srv.URL}
	with := func(r *http.Request) { r.AddCookie(sess) }
	_, body := c.do("GET", "/api/actions", "", with)
	if !strings.Contains(body, `"role": "operator"`) || !strings.Contains(body, `"user": "carol"`) {
		t.Fatalf("actions: %s", body)
	}
	if code, body := c.do("POST", "/api/bypass", `{"host":"shop.example.com","ttl":"1m"}`, with); code != 201 || e.a.Edge.Bypass.List()[0].By != "carol" {
		t.Fatalf("bypass: %d %s", code, body)
	}
	if code, _ := c.do("POST", "/api/hosts", `{"names":["x.example.com"]}`, with); code != 403 {
		t.Fatalf("an operator added a host: %d", code)
	}
	// A proxy's headers mean nothing here.
	if code, _ := c.do("GET", "/api/status", "", func(r *http.Request) { r.Header.Set("X-authentik-groups", "tempeh-admins") }); code != 401 {
		t.Fatalf("headers without a session: %d", code)
	}
	// A cookie someone changed, or one signed with another key.
	forged := *sess
	forged.Value = strings.Replace(sess.Value, ".", "x.", 1)
	if code, _ := c.do("GET", "/api/status", "", func(r *http.Request) { r.AddCookie(&forged) }); code != 401 {
		t.Fatalf("forged session: %d", code)
	}
	// Taken out of every role: the session no longer gets in.
	d.Roles = config.Roles{Admin: []string{"admins"}, Viewer: []string{"staff"}}
	if code, _ := c.do("GET", "/api/status", "", with); code != 403 {
		t.Fatalf("removed from the roles: %d", code)
	}
	d.Roles = config.Roles{Operator: []string{"soc"}}
	// Signing out takes a page of the dashboard and clears the cookie.
	if code, _ := c.do("POST", "/auth/logout", "", func(r *http.Request) { with(r); r.Header.Del(actionHeader) }); code != 403 {
		t.Fatalf("logout from elsewhere: %d", code)
	}
	req, _ := http.NewRequest("POST", srv.URL+"/auth/logout", nil)
	req.Host = dashHost
	req.Header.Set("Origin", "https://"+dashHost)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(actionHeader, "1")
	req.AddCookie(sess)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 || len(resp.Cookies()) != 1 || resp.Cookies()[0].MaxAge >= 0 {
		t.Fatalf("logout: %d %+v", resp.StatusCode, resp.Cookies())
	}
}

// Someone the provider knows but no role names gets no session.
func TestOIDCNoRole(t *testing.T) {
	e := setup(t)
	f := newTestIdP(t)
	d := &e.a.Config().Dashboard
	d.Hosts, d.Auth = []string{dashHost}, "oidc"
	d.Roles = config.Roles{Admin: []string{"admins"}, Viewer: []string{"staff"}}
	d.OIDC = config.OIDC{Issuer: f.srv.URL, ClientID: "tempeh", RedirectURL: "http://" + dashHost + "/tempeh/auth/callback", Session: time.Hour}
	e.a.Auth = NewDashboardAuth(d.OIDC, f.srv.Client())
	e.a.Auth.SetKey([]byte("k"))
	f.claims = func(nonce string) map[string]any {
		return map[string]any{"iss": f.srv.URL, "aud": "tempeh", "sub": "u-2", "nonce": nonce, "exp": time.Now().Add(time.Hour).Unix(), "groups": []string{"guests"}}
	}
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", srv.URL+"/auth/login", nil)
	req.Host = dashHost
	r, _ := noFollow.Do(req)
	start := r.Cookies()[0]
	if start.Path != "/tempeh/auth/" || start.Secure {
		t.Fatalf("under a path, over http: %+v", start)
	}
	to, _ := url.Parse(r.Header.Get("Location"))
	f.nonce = to.Query().Get("nonce")
	req, _ = http.NewRequest("GET", srv.URL+"/auth/callback?code=c&state="+to.Query().Get("state"), nil)
	req.Host = dashHost
	req.AddCookie(start)
	r, _ = noFollow.Do(req)
	for _, c := range r.Cookies() {
		if c.Name == sessionCookie {
			t.Fatalf("a session for nobody's role: %+v", c)
		}
	}
	if r.StatusCode != 403 {
		t.Fatalf("callback: %d", r.StatusCode)
	}
}
