package edge

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// prefixedApp is an app that does not know it is mounted under a prefix:
// it redirects to its own paths and sets cookies for its whole site.
func prefixedApp(t *testing.T) (*httptest.Server, func() (string, http.Header)) {
	t.Helper()
	var mu sync.Mutex
	var lastURI string
	var lastHdr http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastURI, lastHdr = r.RequestURI, r.Header.Clone()
		mu.Unlock()
		switch strings.TrimPrefix(r.URL.Path, "/v2") {
		case "/login":
			http.Redirect(w, r, "/welcome?x=1", http.StatusFound)
		case "/aware": // an app that reads X-Forwarded-Prefix
			http.Redirect(w, r, r.Header.Get("X-Forwarded-Prefix")+"/known", http.StatusFound)
		case "/away":
			http.Redirect(w, r, "https://elsewhere.example.net/x", http.StatusFound)
		case "/own":
			w.Header().Set("Location", "http://"+r.Host+"/home")
			w.WriteHeader(http.StatusSeeOther)
		case "/cookies":
			w.Header().Add("Set-Cookie", "sid=1; Path=/; HttpOnly")
			w.Header().Add("Set-Cookie", "cart=2; path=/cart; Secure")
			w.Header().Add("Set-Cookie", "plain=3")
			w.Header().Add("Set-Cookie", "known=4; Path=/api/x")
		case "/openapi.json":
			io.WriteString(w, `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"servers":[{"url":"/"}],"paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}}}}}`)
		default:
			io.WriteString(w, "app")
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() (string, http.Header) {
		mu.Lock()
		defer mu.Unlock()
		return lastURI, lastHdr
	}
}

func stripHarness(t *testing.T) (*harness, func() (string, http.Header)) {
	t.Helper()
	app, last := prefixedApp(t)
	web, _ := namedService(t, "web")
	h := newHarness(t, `routes:
  shop.example.com:
    - {name: api, path: /api, strip_prefix: true, upstream: "`+app.URL+`/v2"}
    - {upstream: `+web.URL+`}
`)
	return h, last
}

// The upstream gets the path without the prefix, under its own path, with
// the query and escapes as sent, and X-Forwarded-Prefix; the rules and the
// event keep the visitor's path.
func TestStripPrefixRequest(t *testing.T) {
	h, last := stripHarness(t)
	for path, want := range map[string]string{
		"/api/orders":      "/v2/orders",
		"/api":             "/v2/",
		"/api/":            "/v2/",
		"/api/x?a=1&b=%2F": "/v2/x?a=1&b=%2F",
		"/api/caf%C3%A9":   "/v2/caf%C3%A9",
		"/api/a%2Fb":       "/v2/a%2Fb",
	} {
		code, _, ev := h.sendAs("GET", "shop.example.com", path, map[string]string{"X-Forwarded-Prefix": "/evil"})
		uri, hdr := last()
		if code != 200 || uri != want {
			t.Errorf("%s: %d, upstream got %q, want %q", path, code, uri, want)
		}
		if got := hdr.Get("X-Forwarded-Prefix"); got != "/api" {
			t.Errorf("%s: X-Forwarded-Prefix %q", path, got)
		}
		if p, _, _ := strings.Cut(path, "?"); ev.Request.Path != p || ev.Request.Backend != "api" {
			t.Errorf("%s: the event has %q %q", path, ev.Request.Path, ev.Request.Backend)
		}
	}
	// The other route gets the path as it is.
	if _, body, _ := h.sendAs("GET", "shop.example.com", "/apiary", nil); body != "web /apiary" {
		t.Errorf("another route: %q", body)
	}
}

// What comes back gets the prefix again: redirects to the site's own
// paths, and cookie paths, which would otherwise reach the host's other
// backends. What already has it, and other sites, stay as they are.
func TestStripPrefixResponse(t *testing.T) {
	h, _ := stripHarness(t)
	get := func(path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+path, nil)
		req.Host = "shop.example.com"
		req.Header.Set("User-Agent", browserUA)
		req.Header.Set("Accept-Language", "en")
		c := *h.front.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	for path, want := range map[string]string{
		"/api/login": "/api/welcome?x=1",
		"/api/aware": "/api/known",
		"/api/away":  "https://elsewhere.example.net/x",
		"/api/own":   "http://shop.example.com/api/home",
	} {
		if got := get(path).Header.Get("Location"); got != want {
			t.Errorf("%s: Location %q, want %q", path, got, want)
		}
	}
	got := get("/api/cookies").Header.Values("Set-Cookie")
	want := []string{"sid=1; Path=/api; HttpOnly", "cart=2; Path=/api/cart; Secure", "plain=3", "known=4; Path=/api/x"}
	if strings.Join(got, " | ") != strings.Join(want, " | ") {
		t.Errorf("cookies:\n%s\nwant\n%s", strings.Join(got, " | "), strings.Join(want, " | "))
	}
}

func TestStripPrefixHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"/api":      "/",
		"/api/":     "/",
		"/api/x/y":  "/x/y",
		"/api/a%2F": "/a%2F",
		"/apiary":   "",
		"/x/api":    "",
	} {
		u, _ := url.Parse(in)
		ok := stripPrefix(u, "/api")
		if got := u.EscapedPath(); ok != (want != "") || ok && got != want {
			t.Errorf("stripPrefix(%s) = %q %v, want %q", in, got, ok, want)
		}
	}
	for in, want := range map[string]string{
		"a=1; Path=/":             "a=1; Path=/api",
		"a=1;path=/x;Secure":      "a=1; Path=/api/x;Secure",
		"a=1; Path=/api/y":        "a=1; Path=/api/y",
		"a=1; Domain=example.com": "a=1; Domain=example.com",
		"a=1; Path=relative":      "a=1; Path=relative",
	} {
		if got := cookiePathWithPrefix(in, "/api"); got != want {
			t.Errorf("cookie %q -> %q, want %q", in, got, want)
		}
	}
}

// An API behind a route that takes its prefix off: its document is
// fetched without the prefix, and its paths count from it.
func TestStripPrefixDocument(t *testing.T) {
	h, last := stripHarness(t)
	data, err := h.srv.fetchDocument(t.Context(), "shop.example.com", "/api/openapi.json")
	if err != nil || !strings.Contains(string(data), `"openapi"`) {
		t.Fatalf("document: %v %s", err, data)
	}
	if uri, _ := last(); uri != "/v2/openapi.json" {
		t.Errorf("fetched at %q", uri)
	}
	if m := h.srv.mountOf("shop.example.com", "/api/openapi.json"); m != "/api" {
		t.Errorf("mount %q", m)
	}
	if m := h.srv.mountOf("shop.example.com", "/other"); m != "" {
		t.Errorf("mount of another route %q", m)
	}
}
