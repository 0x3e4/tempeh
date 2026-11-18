package clientmeta

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckID(t *testing.T) {
	for _, ok := range []string{
		"https://claude.ai/oauth/claude-code-client-metadata",
		"https://client.example.com/meta.json",
		"https://client.example.com:443/a/b",
	} {
		if err := CheckID(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "client", "http://client.example.com/meta", "https://client.example.com", "https://client.example.com/",
		"https://client.example.com/meta?x=1", "https://client.example.com/meta?", "https://client.example.com/meta#f",
		"https://user@client.example.com/meta", "https://client.example.com:8443/meta", "https://127.0.0.1/meta",
		"https://[::1]/meta", "https://localhost/meta", "https://client.example.com./meta", "https://Client.example.com/meta",
		"https://client.example.com/a/../meta", "https://client.example.com/a/./meta", "https://client.example.com/meta x",
		"https://client.example.com/" + strings.Repeat("a", 260), "ftp://client.example.com/meta", "https:client.example.com/meta",
	} {
		if err := CheckID(bad); err == nil {
			t.Errorf("%q passed", bad)
		}
	}
}

func TestRedirects(t *testing.T) {
	reg := []string{"https://claude.ai/api/mcp/auth_callback", "http://localhost:3118/callback", "http://127.0.0.1/cb"}
	for got, want := range map[string]bool{
		"https://claude.ai/api/mcp/auth_callback":      true,
		"https://claude.ai/api/mcp/auth_callback/":     false,
		"https://claude.ai/api/mcp/auth_callback?x=1":  false,
		"https://CLAUDE.ai/api/mcp/auth_callback":      false,
		"https://evil.example/api/mcp/auth_callback":   false,
		"http://localhost:51234/callback":              true, // any port for loopback
		"http://localhost/callback":                    true,
		"http://localhost:51234/other":                 false,
		"http://127.0.0.1:4000/cb":                     true,
		"http://127.0.0.1:4000/callback":               false,
		"https://localhost:51234/callback":             false,
		"http://localhost.evil.example:51234/callback": false,
		"http://localhost:51234/callback#x":            false,
		"javascript:alert(1)":                          false,
		"https://claude.ai/api/mcp/auth_callback\n":    false,
		"https://user@claude.ai/api/mcp/auth_callback": false,
	} {
		if RedirectAllowed(reg, got) != want {
			t.Errorf("%q: want %v", got, want)
		}
	}
}

func TestSameSite(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"claude.ai", "claude.ai", true},
		{"app.example.com", "auth.example.com", true},
		{"example.com", "evil.com", false},
		{"a.github.io", "b.github.io", false}, // a public suffix: different owners
		{"x.example.co.uk", "y.example.co.uk", true},
		{"example.co.uk", "other.co.uk", false},
	} {
		if SameSite(c.a, c.b) != c.want {
			t.Errorf("%s %s: want %v", c.a, c.b, c.want)
		}
	}
}

const id = "https://client.example.com/meta.json"

func TestParse(t *testing.T) {
	good := `{"client_id":"` + id + `","client_name":"Example","redirect_uris":["https://client.example.com/cb"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}`
	c, err := Parse(id, []byte(good), false)
	if err != nil || c.Name != "Example" || len(c.Redirects) != 1 || c.Host() != "client.example.com" || c.LoopbackOnly() {
		t.Fatalf("%+v %v", c, err)
	}
	for name, doc := range map[string]string{
		"other id":      `{"client_id":"https://evil.example/meta","client_name":"x","redirect_uris":["https://a.example/cb"]}`,
		"no id":         `{"client_name":"x","redirect_uris":["https://a.example/cb"]}`,
		"secret":        `{"client_id":"` + id + `","client_name":"x","redirect_uris":["https://a.example/cb"],"client_secret":"s"}`,
		"jwks":          `{"client_id":"` + id + `","client_name":"x","redirect_uris":["https://a.example/cb"],"jwks_uri":"https://a.example/k"}`,
		"auth method":   `{"client_id":"` + id + `","client_name":"x","redirect_uris":["https://a.example/cb"],"token_endpoint_auth_method":"client_secret_basic"}`,
		"grant":         `{"client_id":"` + id + `","client_name":"x","redirect_uris":["https://a.example/cb"],"grant_types":["client_credentials"]}`,
		"implicit":      `{"client_id":"` + id + `","client_name":"x","redirect_uris":["https://a.example/cb"],"response_types":["token"]}`,
		"no grants":     `{"client_id":"` + id + `","client_name":"x","redirect_uris":["https://a.example/cb"],"grant_types":[]}`,
		"grants type":   `{"client_id":"` + id + `","client_name":"x","redirect_uris":["https://a.example/cb"],"grant_types":"authorization_code"}`,
		"no name":       `{"client_id":"` + id + `","redirect_uris":["https://a.example/cb"]}`,
		"blank name":    `{"client_id":"` + id + `","client_name":"  ","redirect_uris":["https://a.example/cb"]}`,
		"bidi name":     `{"client_id":"` + id + `","client_name":"Claude‮","redirect_uris":["https://a.example/cb"]}`,
		"long name":     `{"client_id":"` + id + `","client_name":"` + strings.Repeat("n", 101) + `","redirect_uris":["https://a.example/cb"]}`,
		"no redirects":  `{"client_id":"` + id + `","client_name":"x","redirect_uris":[]}`,
		"http redirect": `{"client_id":"` + id + `","client_name":"x","redirect_uris":["http://a.example/cb"]}`,
		"custom scheme": `{"client_id":"` + id + `","client_name":"x","redirect_uris":["myapp://cb"]}`,
		"array":         `[]`,
		"null":          `null`,
		"name type":     `{"client_id":"` + id + `","client_name":1,"redirect_uris":["https://a.example/cb"]}`,
	} {
		if _, err := Parse(id, []byte(doc), false); err == nil {
			t.Errorf("%s passed", name)
		}
	}
	loop := `{"client_id":"` + id + `","client_name":"CLI","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"]}`
	if c, err := Parse(id, []byte(loop), false); err != nil || !c.LoopbackOnly() {
		t.Fatalf("loopback: %+v %v", c, err)
	}
}

// fetcherFor sends the fetches for client.example.com to srv.
func fetcherFor(srv *httptest.Server) *Fetcher {
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- the test's own server
	return New(&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
}

func TestFetch(t *testing.T) {
	var hits atomic.Int32
	body := `{"client_id":"` + id + `","client_name":"Example","redirect_uris":["https://client.example.com/cb"]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/meta.json":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "max-age=60") // under the floor: kept 5 minutes
			_, _ = w.Write([]byte(body))
		case "/redirect":
			http.Redirect(w, r, "https://client.example.com/meta.json", http.StatusFound)
		case "/html":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(body))
		case "/big":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"client_name":"` + strings.Repeat("x", 6000) + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := fetcherFor(srv)
	now := time.Now()
	f.now = func() time.Time { return now }
	ctx := context.Background()
	c, err := f.Get(ctx, id, "ada")
	if err != nil || c.Name != "Example" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := f.Get(ctx, id, "ada"); err != nil || hits.Load() != 1 {
		t.Fatalf("cached: %v, %d fetches", err, hits.Load())
	}
	now = now.Add(6 * time.Minute)
	if _, err := f.Get(ctx, id, "ada"); err != nil || hits.Load() != 2 {
		t.Fatalf("after the cache: %v, %d fetches", err, hits.Load())
	}
	for _, path := range []string{"/redirect", "/html", "/big", "/missing"} {
		if _, err := f.Get(ctx, "https://client.example.com"+path, "ada"); err == nil {
			t.Errorf("%s passed", path)
		}
	}
	// A failure is kept a minute: asking again does not fetch again.
	before := hits.Load()
	if _, err := f.Get(ctx, "https://client.example.com/missing", "ada"); err == nil || hits.Load() != before {
		t.Fatal("a failure is cached")
	}
}

func TestBudget(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	f := fetcherFor(srv)
	now := time.Now()
	f.now = func() time.Time { return now }
	for i := range perUser {
		if _, err := f.Get(context.Background(), "https://client.example.com/n"+string(rune('a'+i)), "mallory"); err == ErrBusy {
			t.Fatalf("fetch %d refused", i)
		}
	}
	if _, err := f.Get(context.Background(), "https://client.example.com/one-more", "mallory"); err != ErrBusy {
		t.Fatalf("over the person's budget: %v", err)
	}
	if _, err := f.Get(context.Background(), "https://client.example.com/one-more", "ada"); err == ErrBusy {
		t.Fatal("another person's budget")
	}
	now = now.Add(time.Minute)
	if _, err := f.Get(context.Background(), "https://client.example.com/later", "mallory"); err == ErrBusy {
		t.Fatal("the budget comes back after a minute")
	}
}

// The real fetcher never reaches tempeh's own network, whatever the name
// resolves to, and follows no proxy.
func TestDefaultTransport(t *testing.T) {
	f := New(nil)
	tr := f.client.Transport.(*http.Transport)
	if tr.Proxy != nil || !tr.DisableCompression || f.client.CheckRedirect == nil {
		t.Fatal("proxy, compression or redirects")
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	conn, err := tr.DialContext(context.Background(), "tcp", srv.Listener.Addr().String())
	if err == nil {
		conn.Close()
		t.Fatal("dialled loopback")
	}
}

func TestCacheFor(t *testing.T) {
	for cc, want := range map[string]time.Duration{
		"":                     time.Hour,
		"max-age=60":           5 * time.Minute,
		"max-age=7200, public": 2 * time.Hour,
		"max-age=999999":       24 * time.Hour,
		"no-store":             5 * time.Minute,
		"max-age=-5":           time.Hour,
	} {
		if got := cacheFor(cc); got != want {
			t.Errorf("%q: %v, want %v", cc, got, want)
		}
	}
}

// Claude Code's own document, as claude.ai serves it (2026-11-18): a public
// client sent back to the computer it runs on, on whatever port it picks.
func TestClaudeCode(t *testing.T) {
	const cc = "https://claude.ai/oauth/claude-code-client-metadata"
	doc := `{"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code","client_uri":"https://claude.ai",` +
		`"redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],` +
		`"response_types":["code"],"token_endpoint_auth_method":"none"}`
	if err := CheckID(cc); err != nil {
		t.Fatal(err)
	}
	c, err := Parse(cc, []byte(doc), false)
	if err != nil || c.Name != "Claude Code" || !c.LoopbackOnly() || c.Host() != "claude.ai" {
		t.Fatalf("%+v %v", c, err)
	}
	if !RedirectAllowed(c.Redirects, "http://localhost:3118/callback") || !RedirectAllowed(c.Redirects, "http://127.0.0.1:51000/callback") {
		t.Fatal("a port Claude Code picked")
	}
	if RedirectAllowed(c.Redirects, "https://evil.example/callback") {
		t.Fatal("elsewhere")
	}
}

// claude.ai's connector (web, desktop, phone) as it published itself: it
// names the JWT bearer grant too, which tempeh never grants.
func TestClaudeConnector(t *testing.T) {
	const cid = "https://claude.ai/oauth/mcp-oauth-client-metadata"
	doc := `{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata","client_name":"Claude","client_uri":"https://claude.ai",` +
		`"redirect_uris":["https://claude.ai/api/mcp/auth_callback"],` +
		`"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],` +
		`"response_types":["code"],"token_endpoint_auth_method":"none"}`
	if err := CheckID(cid); err != nil {
		t.Fatal(err)
	}
	c, err := Parse(cid, []byte(doc), false)
	if err != nil || c.Name != "Claude" || c.LoopbackOnly() || c.Host() != "claude.ai" {
		t.Fatalf("%+v %v", c, err)
	}
	if !RedirectAllowed(c.Redirects, "https://claude.ai/api/mcp/auth_callback") || RedirectAllowed(c.Redirects, "https://claude.ai/other") {
		t.Fatal("redirects")
	}
}
