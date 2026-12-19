package api

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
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
	for _, c := range []struct {
		roles config.Roles
		role  Role
		names []string
		want  string
	}{
		{config.Roles{}, RoleAdmin, nil, "default"},
		{roles, RoleViewer, []string{"group:staff"}, "default"}, // no viewer list: everyone in reads
		{roles, RoleOperator, []string{"group:staff", "group:SOC"}, "group:SOC"},
		{roles, RoleAdmin, []string{"group:soc", "email:ROOT@example.com"}, "email:ROOT@example.com"},
		{config.Roles{Admin: []string{"a"}, Viewer: []string{"group:staff"}}, RoleViewer, []string{"user:x", "group:staff"}, "group:staff"},
		{roles, RoleNone, []string{"group:guest"}, ""},
	} {
		if got := grantedBy(c.roles, c.role, c.names); got != c.want {
			t.Errorf("granted %s %v: %q, want %q", c.role, c.names, got, c.want)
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
	if got["enabled"] != true || got["admin"] != false || got["role"] != "operator" || got["user"] != "bob" || got["granted"] != "group:soc" {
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
	// The page is a sign-in page that sends the browser on at once, with
	// the preview a chat app shows for the link: not the provider's page.
	preq, _ := http.NewRequest("GET", srv.URL+"/", nil)
	preq.Host = dashHost
	page, err := noFollow.Do(preq)
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(page.Body)
	page.Body.Close()
	for _, want := range []string{`http-equiv="refresh" content="0; url=auth/login"`, `href="auth/login"`,
		`<meta property="og:title" content="Tempeh dashboard">`,
		`<meta property="og:image" content="https://` + dashHost + `/icon-512.png">`, `href="favicon.ico"`} {
		if page.StatusCode != 200 || !strings.Contains(string(pageBody), want) {
			t.Fatalf("page without a sign-in: %d, no %s in\n%s", page.StatusCode, want, pageBody)
		}
	}
	for _, icon := range []string{"/favicon.ico", "/apple-touch-icon.png", "/icon-512.png"} {
		if r := get(icon); r.StatusCode != 200 {
			t.Fatalf("%s without a sign-in: %d", icon, r.StatusCode)
		}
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
	if r.StatusCode != 302 || to.Query().Has("login_hint") || !strings.HasPrefix(to.String(), f.srv.URL+"/authorize?") || to.Query().Get("redirect_uri") != d.OIDC.RedirectURL {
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

// With ask_name the sign-in page asks for a name and does not leave on its
// own; the name goes to the provider as login_hint, whoever it names, and
// without one the sign-in goes back to the page that asks.
func TestOIDCAskName(t *testing.T) {
	e := setup(t)
	f := newTestIdP(t)
	d := &e.a.Config().Dashboard
	d.Hosts, d.Auth = []string{dashHost}, "oidc"
	d.Roles = config.Roles{Admin: []string{"admins"}}
	d.OIDC = config.OIDC{Issuer: f.srv.URL, ClientID: "tempeh", RedirectURL: "https://" + dashHost + "/auth/callback", Session: time.Hour, AskName: true}
	e.a.Auth = NewDashboardAuth(d.OIDC, f.srv.Client())
	e.a.Auth.SetKey([]byte("k"))
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, path, form string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(form))
		req.Host = dashHost
		if form != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(body)
	}

	// The page asks, and stays.
	page, body := do("GET", "/", "")
	for _, want := range []string{`<form class="auth__form" method="post" action="auth/login">`, `name="user"`, `autocomplete="username"`,
		`<script type="module" src="signin.js?v=` + assets.version + `"></script>`} {
		if page.StatusCode != 200 || !strings.Contains(body, want) {
			t.Fatalf("sign-in page: %d, no %s in\n%s", page.StatusCode, want, body)
		}
	}
	if strings.Contains(body, `http-equiv="refresh"`) {
		t.Fatalf("the page leaves on its own:\n%s", body)
	}
	// Its picture loads without a sign-in, as a module script.
	for _, path := range []string{"/signin.js", "/map.js"} {
		if r, _ := do("GET", path, ""); r.StatusCode != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/javascript") {
			t.Fatalf("%s: %d %s", path, r.StatusCode, r.Header.Get("Content-Type"))
		}
	}
	// No name, a blank one, one too long or with a line break: back to the page.
	for _, form := range []string{"", "user=", "user=+++", "user=" + strings.Repeat("a", 255), "user=a%0Ab"} {
		method := "POST"
		if form == "" {
			method = "GET"
		}
		if r, _ := do(method, "/auth/login", form); r.StatusCode != 303 || r.Header.Get("Location") != "../" || len(r.Cookies()) != 0 {
			t.Fatalf("%s %q: %d %s", method, form, r.StatusCode, r.Header.Get("Location"))
		}
	}
	// Any name goes on alike, known to a role or not, by a page that moves
	// on to the provider. Not a redirect: the page's own CSP has
	// form-action 'self', and a browser refuses a form's redirect to
	// another origin under it.
	refresh := regexp.MustCompile(`<meta http-equiv="refresh" content="0; url=([^"]+)">`)
	for _, name := range []string{"admins", "nobody@example.com"} {
		r, body := do("POST", "/auth/login?user=from-the-url", "user="+url.QueryEscape(" "+name+" "))
		m := refresh.FindStringSubmatch(body)
		if r.StatusCode != 200 || r.Header.Get("Location") != "" || m == nil || r.Cookies()[0].Name != startCookie {
			t.Fatalf("%s: %d %s\n%s", name, r.StatusCode, r.Header.Get("Location"), body)
		}
		if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") {
			t.Fatalf("csp %q", csp)
		}
		to, _ := url.Parse(html.UnescapeString(m[1]))
		if !strings.HasPrefix(to.String(), f.srv.URL+"/authorize?") || to.Query().Get("login_hint") != name ||
			!strings.Contains(body, `href="`+m[1]+`"`) || strings.Contains(body, "from-the-url") {
			t.Fatalf("%s: on to %s\n%s", name, to, body)
		}
	}
	// An error page asks again, without taking the focus from what it says.
	_, body = do("GET", "/auth/callback?error=access_denied", "")
	if !strings.Contains(body, `name="user"`) || strings.Contains(body, "autofocus") {
		t.Fatalf("refused page:\n%s", body)
	}
}

// Tokens made with a role do what that role may, on the admin API: an
// operator token bans but adds no host, a viewer token reads; one taken
// back or expired no longer works, and the hash is never listed.
func TestRoleTokens(t *testing.T) {
	e := setup(t)
	e.a.Tokens, _ = state.NewTokens("")
	make := func(role, ttl string) TokenCreated {
		t.Helper()
		var made TokenCreated
		body := `{"name":"ci ` + role + `","role":"` + role + `","ttl":"` + ttl + `"}`
		if code := e.call("POST", "/v1/tokens", "admin", []byte(body), &made); code != 201 || !strings.HasPrefix(made.Token, "tempeh_"+made.ID+"_") {
			t.Fatalf("make %s: %d %+v", role, code, made)
		}
		return made
	}
	operator, viewer := make("operator", "90d"), make("viewer", "")
	ban := []byte(`{"kind":"ip","value":"198.51.100.9","ttl":"1h"}`)
	for _, c := range []struct {
		token, method, path string
		body                []byte
		want                int
	}{
		{viewer.Token, "GET", "/v1/stats", nil, 200},
		{viewer.Token, "POST", "/v1/bans", ban, 403},
		{operator.Token, "POST", "/v1/bans", ban, 201},
		{operator.Token, "POST", "/v1/hosts", []byte(`{"names":["x.example.com"]}`), 403},
		{operator.Token, "GET", "/v1/tokens", nil, 403}, // tokens are an admin's
		{operator.Token + "x", "GET", "/v1/stats", nil, 401},
		{"tempeh_" + operator.ID + "_forged", "GET", "/v1/stats", nil, 401},
	} {
		if code := e.call(c.method, c.path, c.token, c.body, nil); code != c.want {
			t.Errorf("%.20s %s %s: %d, want %d", c.token, c.method, c.path, code, c.want)
		}
	}
	var list []map[string]any
	if code := e.call("GET", "/v1/tokens", "admin", nil, &list); code != 200 || len(list) != 2 {
		t.Fatalf("list: %d %v", code, list)
	}
	for _, tok := range list {
		if _, ok := tok["hash"]; ok {
			t.Fatalf("a hash listed: %v", tok)
		}
	}
	if code := e.call("DELETE", "/v1/tokens/"+viewer.ID, "admin", nil, nil); code != 204 {
		t.Fatalf("remove: %d", code)
	}
	if code := e.call("GET", "/v1/stats", viewer.Token, nil, nil); code != 401 {
		t.Fatalf("a removed token still works: %d", code)
	}
	// One past its time.
	expired, id, hash := state.NewToken()
	e.a.Tokens.Add(state.TokenEntry{ID: id, Name: "old", Role: "admin", Hash: hash, Added: time.Now().Add(-2 * time.Hour), Expires: time.Now().Add(-time.Hour)})
	if code := e.call("GET", "/v1/stats", expired, nil, nil); code != 401 {
		t.Fatalf("an expired token works: %d", code)
	}
	for _, bad := range []string{`{"name":"","role":"viewer"}`, `{"name":"x","role":"root"}`, `{"name":"x","role":"viewer","ttl":"forever"}`} {
		if code := e.call("POST", "/v1/tokens", "admin", []byte(bad), nil); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
}
