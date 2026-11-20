package edge

import (
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// namedService answers with its name and the path it got, and counts.
func namedService(t *testing.T, name string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, name+" "+r.URL.EscapedPath())
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// sendAs sends a request for host with the given method, raw path and
// headers, and returns the answer, its body and the decision recorded.
func (h *harness) sendAs(method, host, rawPath string, hdr map[string]string) (int, string, events.Event) {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.front.URL+"/", nil)
	req.URL.Opaque = rawPath // sent as written: %2f and dots stay
	req.Host = host
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept-Language", "en")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := h.front.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b), h.srv.Events.Recent(1, nil)[0]
}

func routingHarness(t *testing.T) (*harness, map[string]*atomic.Int64) {
	t.Helper()
	api, apiHits := namedService(t, "api")
	web, webHits := namedService(t, "web")
	beta, betaHits := namedService(t, "beta")
	h := newHarness(t, `backends:
  api: {upstream: [`+api.URL+`]}
  web: {upstream: `+web.URL+`}
routes:
  shop.example.com:
    - name: shop-api
      path: /api/
      methods: [get, POST]
      backend: api
    - name: beta
      when: '"x-beta" in req.headers && req.headers["x-beta"] == "1" && cidr("127.0.0.0/8").containsIP(req.ip)'
      upstream: `+beta.URL+`
    - backend: web
  only-api.example.com:
    - path: /v1
      backend: api
  "*.example.org": {backend: web}
`)
	return h, map[string]*atomic.Int64{"api": apiHits, "web": webHits, "beta": betaHits}
}

// The first route whose path, methods and when hold takes a request, and
// says so in req.backend; named backends are shared.
func TestRoutesByCondition(t *testing.T) {
	h, hits := routingHarness(t)
	for _, c := range []struct {
		method, host, path string
		hdr                map[string]string
		body, backend      string
	}{
		{"GET", "shop.example.com", "/api/orders", nil, "api /api/orders", "shop-api"},
		{"GET", "shop.example.com", "/api", nil, "api /api", "shop-api"},
		{"POST", "shop.example.com", "/api/orders", nil, "api /api/orders", "shop-api"},
		{"DELETE", "shop.example.com", "/api/orders", nil, "web /api/orders", "web"}, // not its method: the next that holds
		{"GET", "shop.example.com", "/apiary", nil, "web /apiary", "web"},            // not under /api
		{"GET", "shop.example.com", "/", map[string]string{"X-Beta": "1"}, "beta /", "beta"},
		{"GET", "shop.example.com", "/", map[string]string{"X-Beta": "0"}, "web /", "web"},
		{"GET", "www.example.org", "/x", nil, "web /x", "web"}, // *.domain, as before
		{"GET", "only-api.example.com", "/v1/users", nil, "api /v1/users", "api"},
	} {
		code, body, ev := h.sendAs(c.method, c.host, c.path, c.hdr)
		if code != 200 || body != c.body || ev.Request.Backend != c.backend {
			t.Errorf("%s %s%s: %d %q backend %q, want %q %q", c.method, c.host, c.path, code, body, ev.Request.Backend, c.body, c.backend)
		}
		if len(ev.Decision.Errors) > 0 {
			t.Errorf("%s %s%s: errors %v", c.method, c.host, c.path, ev.Decision.Errors)
		}
	}
	if hits["api"].Load() != 4 || hits["beta"].Load() != 1 {
		t.Errorf("hits: api %d beta %d", hits["api"].Load(), hits["beta"].Load())
	}
	// Two routes and a host naming api: one upstream, one health check.
	rt := h.srv.routes()
	if len(rt.backends) != 2 || rt.m["shop.example.com"][0].up != rt.m["only-api.example.com"][0].up {
		t.Errorf("backends built %d times apart", len(rt.backends))
	}
	if got := len(h.srv.allUpstreams()); got != 4 { // main, api, web, beta
		t.Errorf("%d upstreams checked", got)
	}
}

// A request no route of its host takes is answered 404 and goes nowhere,
// and counts for the client as an upstream's 404 would.
func TestNoRouteIs404(t *testing.T) {
	h, hits := routingHarness(t)
	code, body, ev := h.sendAs("GET", "only-api.example.com", "/admin", nil)
	if code != 404 || !strings.Contains(body, "Nothing is served") || ev.Decision.Reason != ReasonNoRoute || ev.Request.Backend != "" {
		t.Fatalf("%d %q %q backend %q", code, body, ev.Decision.Reason, ev.Request.Backend)
	}
	if hits["api"].Load() != 0 || h.hits.Load() != 0 {
		t.Error("a request without a route reached an upstream")
	}
	if h.srv.Counters.RouteMisses.Load() != 1 || ev.Request.Status != 404 {
		t.Errorf("misses %d, status %d", h.srv.Counters.RouteMisses.Load(), ev.Request.Status)
	}
	// Hosts without routes keep the main upstream.
	if code, _, ev := h.sendAs("GET", "plain.example.com", "/x", nil); code != 200 || ev.Request.Backend != "" || h.hits.Load() != 1 {
		t.Errorf("a host without routes: %d", code)
	}
}

// A path under a route's as sent but not normalized, or the other way
// round, is refused: tempeh would decide on the one, the upstream read the
// other.
func TestAmbiguousRoutePath(t *testing.T) {
	// A fresh harness each: the blocks add to the client's reputation.
	for _, p := range []string{"/api/..%2fadmin", "/api/../admin", "/static/..%2fapi/orders", "/%61pi/orders", "/x//api/../../api/orders"} {
		h, hits := routingHarness(t)
		code, _, ev := h.sendAs("GET", "shop.example.com", p, nil)
		if ev.Decision.Action != engine.ActionBlock || !strings.Contains(ev.Decision.Reason, "path ambiguous for the route at /api") {
			t.Errorf("%s: %d %s %q (path %q)", p, code, ev.Decision.Action, ev.Decision.Reason, ev.Request.Path)
		}
		if hits["api"].Load()+hits["web"].Load() != 0 {
			t.Errorf("%s reached an upstream", p)
		}
	}
	// An empty segment in front, which Go's client would not send as is.
	h, _ := routingHarness(t)
	c, err := net.Dial("tcp", strings.TrimPrefix(h.front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "GET //api/orders HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: "+browserUA+"\r\nConnection: close\r\n\r\n")
	io.Copy(io.Discard, c)
	c.Close()
	if ev := h.srv.Events.Recent(1, nil)[0]; ev.Request.Path != "//api/orders" || !strings.Contains(ev.Decision.Reason, "path ambiguous") {
		t.Errorf("//api/orders: %q %q", ev.Request.Path, ev.Decision.Reason)
	}
	// Escapes below the route's path are the upstream's business.
	h, _ = routingHarness(t)
	if code, body, _ := h.sendAs("GET", "shop.example.com", "/api/caf%C3%A9", nil); code != 200 || body != "api /api/caf%C3%A9" {
		t.Errorf("an escape below the route: %d %q", code, body)
	}
}

// A when that fails to evaluate takes nothing, and says so in the trace.
func TestRouteConditionError(t *testing.T) {
	web, _ := namedService(t, "web")
	beta, betaHits := namedService(t, "beta")
	h := newHarness(t, `routes:
  shop.example.com:
    - when: req.headers["x-beta"] == "1"
      upstream: `+beta.URL+`
    - upstream: `+web.URL+`
`)
	code, body, ev := h.sendAs("GET", "shop.example.com", "/", nil)
	if code != 200 || body != "web /" || betaHits.Load() != 0 {
		t.Fatalf("%d %q", code, body)
	}
	if len(ev.Decision.Errors) != 1 || !strings.Contains(ev.Decision.Errors[0], "route ") || h.srv.Counters.RouteErrors.Load() != 1 {
		t.Errorf("errors %v, counted %d", ev.Decision.Errors, h.srv.Counters.RouteErrors.Load())
	}
}

// A request past the cost limit of a route's condition is refused: it
// would otherwise count as not holding, and padding would push it onto the
// route after it.
func TestRouteConditionTooLarge(t *testing.T) {
	admin, adminHits := namedService(t, "admin")
	open, openHits := namedService(t, "open")
	h := newHarness(t, `routes:
  shop.example.com:
    - when: '!req.path.matches("^/(`+strings.Repeat("abcdefghij|", 60)+`z)+$")'
      upstream: `+admin.URL+`
    - upstream: `+open.URL+`
`)
	code, _, ev := h.sendAs("GET", "shop.example.com", "/"+strings.Repeat("a", 40000), nil)
	if code != http.StatusForbidden || adminHits.Load()+openHits.Load() != 0 || !strings.Contains(ev.Decision.Reason, "too large for the condition") {
		t.Errorf("%d %q, hits %d %d", code, ev.Decision.Reason, adminHits.Load(), openHits.Load())
	}
	if code, _, _ := h.sendAs("GET", "shop.example.com", "/x", nil); code != 200 || adminHits.Load() != 1 {
		t.Errorf("an ordinary request: %d", code)
	}
}

// Rules see req.backend.
func TestRulesSeeBackend(t *testing.T) {
	api, _ := namedService(t, "api")
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/p.yaml", []byte("rules:\n  - id: api-writes\n    when: req.backend == \"api\" && req.method == \"DELETE\"\n    action: block\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "policies: ["+dir+"]\nbackends: {api: {upstream: "+api.URL+"}}\nroutes:\n  shop.example.com: [{path: /api, backend: api}]\n")
	if _, _, ev := h.sendAs("DELETE", "shop.example.com", "/api/x", nil); ev.Decision.Action != engine.ActionBlock {
		t.Errorf("rule on req.backend: %s", ev.Decision.Action)
	}
	if code, _, _ := h.sendAs("GET", "shop.example.com", "/api/x", nil); code != 200 {
		t.Errorf("GET: %d", code)
	}
}

// tempeh's own requests go where a visitor's GET for the path would.
func TestBackgroundFetchesFollowRoutes(t *testing.T) {
	h, _ := routingHarness(t)
	if u := h.srv.upstreamAt("shop.example.com", "/api/openapi.json"); u == nil || u != h.srv.routes().backends["api"] {
		t.Error("the API's document is not fetched from the API")
	}
	if u := h.srv.upstreamAt("only-api.example.com", "/robots.txt"); u != nil {
		t.Error("a path no route takes has an upstream")
	}
	if u := h.srv.upstreamAt("plain.example.com", "/robots.txt"); u != h.srv.upstream {
		t.Error("a host without routes left the main upstream")
	}
}

// A reload keeps the upstreams whose settings did not change, and what
// they know (here an address taken out after a failure); a changed one is
// built again, and the one dropped lets go of its connections.
func TestReloadKeepsUpstreams(t *testing.T) {
	h, _ := routingHarness(t)
	rt := h.srv.routes()
	api, beta := rt.backends["api"], rt.m["shop.example.com"][1].up
	api.targets[0].down.Store(time.Now().Add(time.Hour).UnixNano())

	h.srv.SetLimits(h.srv.cfg) // a reload that changes no route, as a rule edit makes
	rt2 := h.srv.routes()
	if rt2 == rt || rt2.backends["api"] != api || rt2.m["shop.example.com"][1].up != beta {
		t.Fatal("a reload that changed no route built the upstreams again")
	}
	if api.targets[0].down.Load() == 0 {
		t.Fatal("the address taken out came back with the reload")
	}

	other, _ := namedService(t, "other")
	c := *h.srv.cfg
	c.Backends = maps.Clone(c.Backends)
	b := c.Backends["api"]
	b.Upstream = config.Upstreams{{URL: other.URL, Weight: 1}}
	c.Backends["api"] = b
	h.srv.SetLimits(&c)
	rt3 := h.srv.routes()
	if rt3.backends["api"] == api || rt3.m["shop.example.com"][1].up != beta || rt3.backends["web"] != rt.backends["web"] {
		t.Fatal("a changed backend was kept, or an unchanged one built again")
	}
}

// The route tester picks as the edge does: the same route for the same
// request, the same refusal of an ambiguous path.
func TestRouteTrierAgrees(t *testing.T) {
	h, _ := routingHarness(t)
	tr, err := NewRouteTrier(h.srv.cfg.Routes["shop.example.com"])
	if err != nil {
		t.Fatal(err)
	}
	live := h.srv.routes().m["shop.example.com"]
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/x"}, {"DELETE", "/api/x"}, {"GET", "/"}, {"GET", "/api%2fx"}, {"POST", "/api"},
	} {
		req := &engine.Request{Method: c.method, Host: "shop.example.com", Path: c.path, Headers: map[string]string{}, ClientIP: "203.0.113.5"}
		got := tr.Try(req)
		i, ambiguous, _, _ := pickRoute(live, req)
		if got.Index != i || got.Ambiguous != ambiguous {
			t.Errorf("%s %s: tester %+v, edge %d %q", c.method, c.path, got, i, ambiguous)
		}
	}
}
