package edge

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/cache"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/state"
)

func with(h map[string]string, more ...string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[k] = v
	}
	for i := 0; i+1 < len(more); i += 2 {
		out[more[i]] = more[i+1]
	}
	return out
}

// A host the cache keeps: what the upstream makes public is answered from
// the cache, once the rules let the request through.
func TestCacheAnswers(t *testing.T) {
	h := newHarness(t, "cache:\n  hosts: [\"*\"]\n")
	path := "/html?cache=public,%20max-age=60"
	_, body, ev := h.askFor("GET", path, browserHeaders)
	if ev.Cache != string(cache.Miss) || body != "<!doctype html><title>page</title>" {
		t.Fatalf("first: %q %q", ev.Cache, body)
	}
	before := h.hits.Load()
	resp, body, ev := h.askFor("GET", path, browserHeaders)
	if ev.Cache != string(cache.Hit) || h.hits.Load() != before || body != "<!doctype html><title>page</title>" {
		t.Fatalf("second: %q, %d upstream requests, %q", ev.Cache, h.hits.Load()-before, body)
	}
	if resp.Header.Get("Age") == "" || ev.Decision.Action != "allow" {
		t.Errorf("hit: %v %s", resp.Header, ev.Decision.Action)
	}

	// The rules still judge it first: a scanner gets no page from the cache.
	resp, _, ev = h.askFor("GET", path, map[string]string{"User-Agent": "sqlmap/1.8.2#stable (https://sqlmap.org)"})
	if resp.StatusCode != http.StatusForbidden || ev.Cache != "" {
		t.Errorf("scanner: %d %q", resp.StatusCode, ev.Cache)
	}

	// A visitor with cookies goes upstream, and so does what is not public.
	if _, _, ev = h.askFor("GET", path, with(browserHeaders, "Cookie", "sid=1")); ev.Cache != string(cache.Bypass) || ev.CacheReason != cache.ReasonCookie {
		t.Errorf("cookie: %q %q", ev.Cache, ev.CacheReason)
	}
	if _, _, ev = h.askFor("GET", "/html?cache=max-age=60", browserHeaders); ev.Cache != string(cache.Dynamic) || ev.CacheReason != cache.ReasonNotPublic {
		t.Errorf("not public: %q %q", ev.Cache, ev.CacheReason)
	}
	// An answer setting a cookie is never kept.
	if _, _, ev = h.askFor("GET", "/cookie?set=sid%3D1", browserHeaders); ev.Cache != string(cache.Dynamic) {
		t.Errorf("set-cookie: %q %q", ev.Cache, ev.CacheReason)
	}

	var metrics strings.Builder
	h.srv.WriteMetrics(&metrics)
	if !strings.Contains(metrics.String(), `tempeh_cache_total{outcome="hit"} 1`) || !strings.Contains(metrics.String(), "tempeh_cache_entries 1") {
		t.Errorf("metrics:\n%s", metrics.String())
	}
}

// A host the cache does not name is not kept.
func TestCacheOffByDefault(t *testing.T) {
	h := newHarness(t, "")
	h.askFor("GET", "/html?cache=public,%20max-age=60", browserHeaders)
	before := h.hits.Load()
	if _, _, ev := h.askFor("GET", "/html?cache=public,%20max-age=60", browserHeaders); ev.Cache != "" || h.hits.Load() != before+1 {
		t.Errorf("kept without cache.hosts: %q", ev.Cache)
	}
}

// A rule keeps a path the upstream does not make public, and takes the
// cookies off its requests: what is kept is what anyone gets.
func TestCacheRule(t *testing.T) {
	h := newHarness(t, "cache:\n  hosts: [\"*\"]\n  rules:\n    - {path: /missing/**, bypass: true}\n    - {path: /, ttl: 1h, ignore_cookies: true}\n")
	if _, body, ev := h.askFor("GET", "/", with(browserHeaders, "Cookie", "sid=secret")); ev.Cache != string(cache.Miss) || body != "hello" {
		t.Fatalf("first: %q %q", ev.Cache, body)
	}
	if h.lastHdr.Get("Cookie") != "" {
		t.Errorf("the upstream got the cookie: %q", h.lastHdr.Get("Cookie"))
	}
	if _, _, ev := h.askFor("GET", "/", with(browserHeaders, "Cookie", "sid=other")); ev.Cache != string(cache.Hit) {
		t.Errorf("second: %q", ev.Cache)
	}
	if _, _, ev := h.askFor("GET", "/missing/x", browserHeaders); ev.Cache != "" {
		t.Errorf("bypassed path: %q", ev.Cache)
	}
}

// Many visitors asking a page not kept yet ask the upstream once.
func TestCacheCollapses(t *testing.T) {
	h := newHarness(t, "cache:\n  hosts: [\"*\"]\n")
	path := "/html?cache=public,%20max-age=60&n=1"
	h.askFor("GET", path, browserHeaders)
	before := h.hits.Load()
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("GET", h.front.URL+path, nil)
			for k, v := range browserHeaders {
				req.Header.Set(k, v)
			}
			if resp, err := h.front.Client().Do(req); err == nil {
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	if n := h.hits.Load() - before; n != 0 {
		t.Errorf("%d upstream requests for a page kept", n)
	}
}

// A sticky upstream's cookie is the visitor's: it does not keep the
// answer from being kept, and is never given from the cache.
func TestCacheSticky(t *testing.T) {
	h := newHarness(t, "upstream_balance: {sticky: cookie}\ncache:\n  hosts: [\"*\"]\n")
	path := "/html?cache=public,%20max-age=60"
	resp, _, ev := h.askFor("GET", path, browserHeaders)
	if ev.Cache != string(cache.Miss) || !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), ";"), "tempeh_srv=") {
		t.Fatalf("first: %q %v", ev.Cache, resp.Header.Values("Set-Cookie"))
	}
	resp, _, ev = h.askFor("GET", path, browserHeaders)
	if ev.Cache != string(cache.Hit) || strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), ";"), "tempeh_srv=") {
		t.Errorf("second: %q %v", ev.Cache, resp.Header.Values("Set-Cookie"))
	}
}

// A purge drops what the cache keeps of a host's paths under a prefix, on
// this worker at once.
func TestCachePurge(t *testing.T) {
	h := newHarness(t, "cache:\n  hosts: [\"*\"]\n")
	for _, p := range []string{"/html/a?cache=public,%20max-age=60", "/html?cache=public,%20max-age=60"} {
		h.askFor("GET", p, browserHeaders)
		if _, _, ev := h.askFor("GET", p, browserHeaders); ev.Cache != string(cache.Hit) {
			t.Fatalf("%s: %q", p, ev.Cache)
		}
	}
	if _, err := h.srv.CachePurges.Add(state.CachePurge{Host: "*", Path: "/html/"}); err != nil {
		t.Fatal(err)
	}
	if n := h.srv.ApplyPurges(); n != 1 {
		t.Errorf("purged %d addresses, want 1", n)
	}
	if n := h.srv.ApplyPurges(); n != 0 {
		t.Errorf("applied twice: %d", n)
	}
	if _, _, ev := h.askFor("GET", "/html/a?cache=public,%20max-age=60", browserHeaders); ev.Cache != string(cache.Miss) {
		t.Errorf("purged path: %q", ev.Cache)
	}
	if _, _, ev := h.askFor("GET", "/html?cache=public,%20max-age=60", browserHeaders); ev.Cache != string(cache.Hit) {
		t.Errorf("other path: %q", ev.Cache)
	}

	// The upstream's connections are counted, opened or kept open.
	var n int64
	for _, u := range h.srv.UpstreamTargets() {
		n += u.ConnsNew + u.ConnsReused
	}
	if n == 0 {
		t.Error("no upstream connections counted")
	}
	// What the cache answered goes into the statistics.
	o := Observation(&events.Event{Request: engine.Request{Host: "example.com", Time: time.Now()}, Cache: "hit", ResponseBytes: 10})
	if !o.CacheAsked || !o.Cached {
		t.Errorf("observation %+v", o)
	}
}

// features.cache off: no request is the cache's, what it kept is dropped
// on reload, and none of it comes back once the cache is on again.
func TestCacheTurnedOff(t *testing.T) {
	h := newHarness(t, "cache:\n  hosts: [\"*\"]\nfeatures: {cache: false}\n")
	path := "/html?cache=public,%20max-age=60"
	for i := 0; i < 2; i++ {
		before := h.hits.Load()
		if _, _, ev := h.askFor("GET", path, browserHeaders); ev.Cache != "" || h.hits.Load() != before+1 {
			t.Errorf("off, %d: %q", i, ev.Cache)
		}
	}
	if st := h.srv.CacheStats(); st.Entries != 0 {
		t.Errorf("kept while off: %+v", st)
	}

	on, off := true, false
	cfg := *h.srv.cfg
	cfg.Features.Cache = &on
	h.srv.SetLimits(&cfg)
	h.askFor("GET", path, browserHeaders)
	if _, _, ev := h.askFor("GET", path, browserHeaders); ev.Cache != string(cache.Hit) {
		t.Fatalf("on: %q", ev.Cache)
	}
	off2 := cfg
	off2.Features.Cache = &off
	h.srv.SetLimits(&off2)
	if st := h.srv.CacheStats(); st.Entries != 0 {
		t.Errorf("kept after turned off: %+v", st)
	}
	h.srv.SetLimits(&cfg)
	if _, _, ev := h.askFor("GET", path, browserHeaders); ev.Cache != string(cache.Miss) {
		t.Errorf("on again: %q, kept from before", ev.Cache)
	}
}
