package cache

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// origin is an upstream that answers with what answer gives, counting
// the requests.
type origin struct {
	calls  atomic.Int64
	answer func(r *http.Request) (*http.Response, error)
	gate   chan struct{} // if set, each request waits for it
}

func (o *origin) RoundTrip(r *http.Request) (*http.Response, error) {
	o.calls.Add(1)
	if o.gate != nil {
		select {
		case <-o.gate:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	return o.answer(r)
}

func answer(status int, body string, header ...string) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		for i := 0; i+1 < len(header); i += 2 {
			h.Add(header[i], header[i+1])
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)), Request: r}, nil
	}
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func setup(o *origin) (*Transport, *clock) {
	c := &clock{now: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
	s := NewStore(1<<20, 64<<10)
	s.now = c.Now
	return &Transport{Next: o, Store: s}, c
}

func get(t *testing.T, tr *Transport, p Policy, path string, header ...string) (*http.Response, string, *Ask) {
	t.Helper()
	return do(t, tr, p, http.MethodGet, path, header...)
}

func do(t *testing.T, tr *Transport, p Policy, method, path string, header ...string) (*http.Response, string, *Ask) {
	t.Helper()
	a := &Ask{Site: "example.com", Scope: "upstream", Policy: p}
	r, _ := http.NewRequestWithContext(With(context.Background(), a), method, "http://example.com"+path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	resp, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b), a
}

func TestPublicIsKept(t *testing.T) {
	o := &origin{answer: answer(200, "hello", "Cache-Control", "public, max-age=60", "ETag", `"a"`)}
	tr, c := setup(o)
	_, body, a := get(t, tr, Policy{}, "/x")
	if a.Outcome != Miss || body != "hello" {
		t.Fatalf("first: %s %q", a.Outcome, body)
	}
	c.add(30 * time.Second)
	resp, body, a := get(t, tr, Policy{}, "/x")
	if a.Outcome != Hit || body != "hello" || o.calls.Load() != 1 {
		t.Fatalf("second: %s %q, %d calls", a.Outcome, body, o.calls.Load())
	}
	if resp.Header.Get("Age") != "30" {
		t.Errorf("Age %q, want 30", resp.Header.Get("Age"))
	}
	// Another query is another address.
	if _, _, a = get(t, tr, Policy{}, "/x?y=1"); a.Outcome != Miss {
		t.Errorf("other query: %s", a.Outcome)
	}
}

func TestNotKept(t *testing.T) {
	cases := []struct {
		name   string
		status int
		header []string
		reason string
	}{
		{"no cache-control", 200, nil, ReasonNotPublic},
		{"max-age only", 200, []string{"Cache-Control", "max-age=60"}, ReasonNotPublic},
		{"private", 200, []string{"Cache-Control", "public, private, max-age=60"}, ReasonControl},
		{"no-store", 200, []string{"Cache-Control", "public, max-age=60, no-store"}, ReasonControl},
		{"no-cache", 200, []string{"Cache-Control", `public, max-age=60, no-cache="Set-Cookie"`}, ReasonControl},
		{"conflict", 200, []string{"Cache-Control", "public, max-age=60", "Cache-Control", "max-age=10"}, ReasonControl},
		{"set-cookie", 200, []string{"Cache-Control", "public, max-age=60", "Set-Cookie", "sid=1"}, ReasonSetCookie},
		{"vary star", 200, []string{"Cache-Control", "public, max-age=60", "Vary", "Accept, *"}, ReasonVary},
		{"no lifetime", 200, []string{"Cache-Control", "public"}, ReasonNoLifetime},
		{"max-age 0", 200, []string{"Cache-Control", "public, max-age=0"}, ReasonNoLifetime},
		{"too old", 200, []string{"Cache-Control", "public, max-age=60", "Age", "61"}, ReasonNoLifetime},
		{"bad expires", 200, []string{"Cache-Control", "public", "Expires", "0"}, ReasonNoLifetime},
		{"server error", 500, []string{"Cache-Control", "public, max-age=60"}, ""},
		{"partial", 206, []string{"Cache-Control", "public, max-age=60", "Content-Range", "bytes 0-1/5"}, ReasonControl},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := &origin{answer: answer(tc.status, "x", tc.header...)}
			tr, _ := setup(o)
			_, _, a := get(t, tr, Policy{}, "/")
			if tc.reason != "" && tc.reason != ReasonControl && a.Reason != tc.reason {
				t.Errorf("reason %q, want %q", a.Reason, tc.reason)
			}
			get(t, tr, Policy{}, "/")
			if o.calls.Load() != 2 {
				t.Errorf("%d calls, want 2: it was kept", o.calls.Load())
			}
		})
	}
}

func TestRequestsNotAnswered(t *testing.T) {
	o := &origin{answer: answer(200, "x", "Cache-Control", "public, max-age=60")}
	tr, _ := setup(o)
	get(t, tr, Policy{}, "/") // kept
	for _, h := range [][]string{
		{"Authorization", "Bearer x"},
		{"Cookie", "sid=1"},
		{"Range", "bytes=0-1"},
		{"If-Match", `"a"`},
	} {
		_, _, a := get(t, tr, Policy{}, "/", h...)
		if a.Outcome != Bypass {
			t.Errorf("%s: %s, want bypass", h[0], a.Outcome)
		}
	}
	if _, _, a := do(t, tr, Policy{}, http.MethodPost, "/form"); a.Outcome != Bypass || a.Reason != ReasonMethod {
		t.Errorf("POST: %s %s", a.Outcome, a.Reason)
	}
	// A client's own no-cache does not send it past the cache.
	if _, _, a := get(t, tr, Policy{}, "/", "Cache-Control", "no-cache", "Pragma", "no-cache"); a.Outcome != Hit {
		t.Errorf("no-cache asked: %s", a.Outcome)
	}
	if o.calls.Load() != 6 {
		t.Errorf("%d calls, want 6", o.calls.Load())
	}
}

func TestRuleTTL(t *testing.T) {
	var sawCookie atomic.Bool
	o := &origin{answer: func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Cookie") != "" {
			sawCookie.Store(true)
		}
		return answer(200, "asset", "Cache-Control", "max-age=5")(r)
	}}
	tr, c := setup(o)
	p := Policy{TTL: time.Hour, IgnoreCookies: true}
	_, _, a := get(t, tr, p, "/app.js", "Cookie", "sid=secret")
	if a.Outcome != Miss || sawCookie.Load() {
		t.Fatalf("first: %s, cookie sent %v", a.Outcome, sawCookie.Load())
	}
	c.add(30 * time.Minute)
	if _, body, a := get(t, tr, p, "/app.js", "Cookie", "sid=other"); a.Outcome != Hit || body != "asset" {
		t.Fatalf("rule kept it: %s %q", a.Outcome, body)
	}
	// What the upstream forbids, a rule does not keep.
	o.answer = answer(200, "mine", "Cache-Control", "private")
	if _, _, a := get(t, tr, p, "/me.js"); a.Reason != ReasonControl {
		t.Errorf("private under a rule: %s %s", a.Outcome, a.Reason)
	}
	// Nor an error.
	o.answer = answer(404, "gone", "Cache-Control", "public, max-age=600")
	if _, _, a := get(t, tr, p, "/gone.js"); a.Reason != ReasonStatus {
		t.Errorf("404 under a rule: %s %s", a.Outcome, a.Reason)
	}
}

func TestVary(t *testing.T) {
	o := &origin{answer: func(r *http.Request) (*http.Response, error) {
		return answer(200, "lang "+r.Header.Get("Accept-Language"), "Cache-Control", "public, max-age=60", "Vary", "accept-language")(r)
	}}
	tr, _ := setup(o)
	get(t, tr, Policy{}, "/", "Accept-Language", "de")
	get(t, tr, Policy{}, "/", "Accept-Language", "en")
	_, body, a := get(t, tr, Policy{}, "/", "Accept-Language", "de")
	if a.Outcome != Hit || body != "lang de" {
		t.Errorf("de: %s %q", a.Outcome, body)
	}
	_, body, a = get(t, tr, Policy{}, "/", "Accept-Language", "en")
	if a.Outcome != Hit || body != "lang en" {
		t.Errorf("en: %s %q", a.Outcome, body)
	}
	if o.calls.Load() != 2 {
		t.Errorf("%d calls, want 2", o.calls.Load())
	}
}

func TestEncodingWithoutVary(t *testing.T) {
	o := &origin{answer: func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			return answer(200, "GZ", "Cache-Control", "public, max-age=60", "Content-Encoding", "gzip")(r)
		}
		return answer(200, "plain", "Cache-Control", "public, max-age=60")(r)
	}}
	tr, _ := setup(o)
	get(t, tr, Policy{}, "/", "Accept-Encoding", "gzip")
	// The upstream forgot Vary: a client that takes no gzip never gets it.
	_, body, a := get(t, tr, Policy{}, "/")
	if body != "plain" || a.Outcome != Miss {
		t.Fatalf("identity: %s %q", a.Outcome, body)
	}
	if _, body, _ = get(t, tr, Policy{}, "/", "Accept-Encoding", "br, gzip;q=0"); body != "plain" {
		t.Errorf("gzip;q=0 got %q", body)
	}
	if _, body, a = get(t, tr, Policy{}, "/", "Accept-Encoding", "gzip, br"); body != "GZ" || a.Outcome != Hit {
		t.Errorf("gzip again: %s %q", a.Outcome, body)
	}
}

func TestCollapse(t *testing.T) {
	o := &origin{answer: answer(200, "once", "Cache-Control", "public, max-age=60"), gate: make(chan struct{})}
	tr, _ := setup(o)
	const n = 20
	var wg sync.WaitGroup
	asks := make([]*Ask, n)
	bodies := make([]string, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, bodies[i], asks[i] = get(t, tr, Policy{}, "/hot")
		}()
	}
	for o.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // the rest are waiting now
	close(o.gate)
	wg.Wait()
	if o.calls.Load() != 1 {
		t.Fatalf("%d upstream calls, want 1", o.calls.Load())
	}
	collapsed := 0
	for i := range n {
		if bodies[i] != "once" {
			t.Errorf("request %d got %q", i, bodies[i])
		}
		if asks[i].Collapsed {
			collapsed++
		}
	}
	if collapsed != n-1 {
		t.Errorf("%d collapsed, want %d", collapsed, n-1)
	}
}

func TestCollapseNotKept(t *testing.T) {
	o := &origin{answer: answer(200, "yours", "Set-Cookie", "sid=1", "Cache-Control", "public, max-age=60"), gate: make(chan struct{})}
	tr, _ := setup(o)
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			get(t, tr, Policy{}, "/dyn")
		}()
	}
	for o.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(o.gate)
	wg.Wait()
	// Each got its own: an answer that sets a cookie goes to no one else.
	if o.calls.Load() != 5 {
		t.Fatalf("%d calls, want 5", o.calls.Load())
	}
	// Now the address is marked: no more waiting.
	if _, _, a := get(t, tr, Policy{}, "/dyn"); a.Outcome != Dynamic || a.Reason != ReasonPass {
		t.Errorf("after: %s %s", a.Outcome, a.Reason)
	}
}

func TestRevalidate(t *testing.T) {
	var conditional atomic.Value
	conditional.Store("")
	o := &origin{answer: func(r *http.Request) (*http.Response, error) {
		if inm := r.Header.Get("If-None-Match"); inm != "" {
			conditional.Store(inm)
			return answer(304, "", "Cache-Control", "public, max-age=60", "ETag", `"v1"`)(r)
		}
		return answer(200, "body", "Cache-Control", "public, max-age=60", "ETag", `"v1"`, "Content-Type", "text/plain")(r)
	}}
	tr, c := setup(o)
	get(t, tr, Policy{}, "/")
	c.add(90 * time.Second)
	resp, body, a := get(t, tr, Policy{}, "/")
	if a.Outcome != Revalidated || body != "body" || conditional.Load() != `"v1"` {
		t.Fatalf("revalidated: %s %q, asked %v", a.Outcome, body, conditional.Load())
	}
	if resp.Header.Get("Content-Type") != "text/plain" {
		t.Errorf("Content-Type %q kept from the answer", resp.Header.Get("Content-Type"))
	}
	if _, _, a = get(t, tr, Policy{}, "/"); a.Outcome != Hit {
		t.Errorf("after: %s", a.Outcome)
	}
}

func TestClientConditional(t *testing.T) {
	var asked atomic.Value
	asked.Store("")
	o := &origin{answer: func(r *http.Request) (*http.Response, error) {
		asked.Store(r.Header.Get("If-None-Match"))
		return answer(200, "body", "Cache-Control", "public, max-age=60", "ETag", `W/"v1"`)(r)
	}}
	tr, _ := setup(o)
	resp, _, _ := get(t, tr, Policy{}, "/", "If-None-Match", `"v1"`)
	if resp.StatusCode != 304 || asked.Load() != "" {
		t.Fatalf("first: %d, upstream asked %q", resp.StatusCode, asked.Load())
	}
	resp, body, _ := get(t, tr, Policy{}, "/")
	if resp.StatusCode != 200 || body != "body" {
		t.Fatalf("whole: %d %q", resp.StatusCode, body)
	}
	resp, _, _ = get(t, tr, Policy{}, "/", "If-None-Match", `"v0", W/"v1"`)
	if resp.StatusCode != 304 || resp.Header.Get("ETag") != `W/"v1"` {
		t.Errorf("hit: %d %q", resp.StatusCode, resp.Header.Get("ETag"))
	}
	if resp, _, _ = get(t, tr, Policy{}, "/", "If-None-Match", `"v2"`); resp.StatusCode != 200 {
		t.Errorf("other tag: %d", resp.StatusCode)
	}
}

func TestStaleWhileRevalidate(t *testing.T) {
	n := atomic.Int64{}
	o := &origin{answer: func(r *http.Request) (*http.Response, error) {
		v := n.Add(1)
		return answer(200, "v"+string(rune('0'+v)), "Cache-Control", "public, max-age=10, stale-while-revalidate=60")(r)
	}}
	tr, c := setup(o)
	get(t, tr, Policy{}, "/")
	c.add(20 * time.Second)
	_, body, a := get(t, tr, Policy{}, "/")
	if a.Outcome != Updating || body != "v1" {
		t.Fatalf("updating: %s %q", a.Outcome, body)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, body, a = get(t, tr, Policy{}, "/")
		if body == "v2" && a.Outcome == Hit {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never updated: %s %q", a.Outcome, body)
		}
		time.Sleep(5 * time.Millisecond)
	}
	c.add(100 * time.Second) // past stale-while-revalidate, and no validator: gone
	if _, body, a = get(t, tr, Policy{}, "/"); a.Outcome != Miss || body != "v3" {
		t.Errorf("past it: %s %q", a.Outcome, body)
	}
}

func TestStaleIfError(t *testing.T) {
	o := &origin{answer: answer(200, "good", "Cache-Control", "public, max-age=10")}
	tr, c := setup(o)
	p := Policy{StaleIfError: time.Minute}
	get(t, tr, p, "/")
	c.add(30 * time.Second)
	o.answer = answer(503, "down")
	if _, body, a := get(t, tr, p, "/"); a.Outcome != Stale || body != "good" {
		t.Fatalf("503: %s %q", a.Outcome, body)
	}
	o.answer = func(*http.Request) (*http.Response, error) { return nil, errors.New("refused") }
	if _, body, a := get(t, tr, p, "/"); a.Outcome != Stale || body != "good" {
		t.Fatalf("error: %s %q", a.Outcome, body)
	}
	c.add(time.Minute) // past it, and no validator: gone
	o.answer = answer(503, "down")
	if resp, _, a := get(t, tr, p, "/"); a.Outcome != Miss || resp.StatusCode != 503 {
		t.Errorf("past: %s %d", a.Outcome, resp.StatusCode)
	}
}

func TestMustRevalidateTakesStaleBack(t *testing.T) {
	o := &origin{answer: answer(200, "good", "Cache-Control", "public, max-age=10, must-revalidate, stale-if-error=600")}
	tr, c := setup(o)
	p := Policy{StaleIfError: time.Hour}
	get(t, tr, p, "/")
	c.add(30 * time.Second)
	o.answer = answer(503, "down")
	if resp, _, _ := get(t, tr, p, "/"); resp.StatusCode != 503 {
		t.Errorf("stale given despite must-revalidate: %d", resp.StatusCode)
	}
}

func TestHead(t *testing.T) {
	o := &origin{answer: answer(200, "body", "Cache-Control", "public, max-age=60")}
	tr, _ := setup(o)
	if _, _, a := do(t, tr, Policy{}, http.MethodHead, "/"); a.Outcome != Miss {
		t.Fatalf("head first: %s", a.Outcome)
	}
	get(t, tr, Policy{}, "/")
	resp, body, a := do(t, tr, Policy{}, http.MethodHead, "/")
	if a.Outcome != Hit || body != "" || resp.ContentLength != 4 {
		t.Errorf("head hit: %s %q %d", a.Outcome, body, resp.ContentLength)
	}
}

func TestTooLarge(t *testing.T) {
	big := strings.Repeat("x", 70<<10)
	o := &origin{answer: func(r *http.Request) (*http.Response, error) {
		resp, _ := answer(200, big, "Cache-Control", "public, max-age=60")(r)
		resp.ContentLength = -1 // unknown until read
		return resp, nil
	}}
	tr, _ := setup(o)
	_, body, a := get(t, tr, Policy{}, "/big")
	if body != big || a.Reason != ReasonTooLarge {
		t.Fatalf("got %d bytes, %s %s", len(body), a.Outcome, a.Reason)
	}
	if _, _, a = get(t, tr, Policy{}, "/big"); a.Reason != ReasonPass {
		t.Errorf("second: %s %s", a.Outcome, a.Reason)
	}
}

func TestBrokenBody(t *testing.T) {
	o := &origin{answer: func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Cache-Control": {"public, max-age=60"}},
			Body: io.NopCloser(io.MultiReader(strings.NewReader("half"), errReader{io.ErrUnexpectedEOF})), ContentLength: -1, Request: r}, nil
	}}
	tr, _ := setup(o)
	a := &Ask{Scope: "example.com"}
	r, _ := http.NewRequestWithContext(With(context.Background(), a), http.MethodGet, "http://example.com/", nil)
	resp, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	if string(b) != "half" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("got %q, %v", b, err)
	}
	if st := tr.Store.Stats(); st.Entries != 0 {
		t.Errorf("kept a broken answer: %+v", st)
	}
}

func TestEvictionAndPurge(t *testing.T) {
	body := strings.Repeat("y", 30<<10)
	o := &origin{answer: answer(200, body, "Cache-Control", "public, max-age=600")}
	c := &clock{now: time.Now()}
	s := NewStore(100<<10, 64<<10)
	s.now = c.Now
	tr := &Transport{Next: o, Store: s}
	for _, p := range []string{"/a", "/b", "/c", "/d"} {
		get(t, tr, Policy{}, p)
	}
	st := s.Stats()
	if st.Bytes > st.Max || st.Entries != 3 {
		t.Fatalf("stats %+v", st)
	}
	if _, _, a := get(t, tr, Policy{}, "/a"); a.Outcome != Miss {
		t.Errorf("/a should have gone first: %s", a.Outcome)
	}
	n := s.Purge(func(k Key) bool { return strings.HasPrefix(k.URI, "/a") })
	if n != 1 {
		t.Errorf("purged %d", n)
	}
	if _, _, a := get(t, tr, Policy{}, "/a"); a.Outcome != Miss {
		t.Errorf("after purge: %s", a.Outcome)
	}
	s.Resize(40<<10, 64<<10)
	if st := s.Stats(); st.Bytes > 40<<10 {
		t.Errorf("after resize %+v", st)
	}
}

func TestTooManyVariants(t *testing.T) {
	o := &origin{answer: answer(200, "x", "Cache-Control", "public, max-age=600", "Vary", "User-Agent")}
	tr, _ := setup(o)
	for i := range 20 {
		get(t, tr, Policy{}, "/", "User-Agent", "ua"+string(rune('a'+i)))
	}
	for k, list := range tr.Store.keys {
		if n := len(list); n > maxVariants {
			t.Errorf("%v: %d variants kept", k, n)
		}
	}
}

func TestParseControl(t *testing.T) {
	d, ok := parseControl(http.Header{"Cache-Control": {`Public, max-age="60", private="Set-Cookie, X", s-maxage=99999999999999`}})
	if !ok {
		t.Fatal("not ok")
	}
	if !d.has("public") || d["private"] != "Set-Cookie, X" {
		t.Errorf("%v", d)
	}
	if v, _ := d.seconds("max-age"); v != time.Minute {
		t.Errorf("max-age %v", v)
	}
	if v, _ := d.seconds("s-maxage"); v != (1<<31)*time.Second {
		t.Errorf("s-maxage %v", v)
	}
	if _, ok := parseControl(http.Header{"Cache-Control": {`private="open`}}); ok {
		t.Error("unterminated quote read")
	}
}

func FuzzParseControl(f *testing.F) {
	for _, s := range []string{`public, max-age=60`, `private="a, b"`, `a="\"`, `,,=,`, `x="y\\"z"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		parseControl(http.Header{"Cache-Control": {s}})
	})
}

// A request that changes something drops what is kept of its address, and
// of the address its answer names.
func TestUnsafeInvalidates(t *testing.T) {
	o := &origin{answer: answer(200, "page", "Cache-Control", "public, max-age=600")}
	tr, _ := setup(o)
	get(t, tr, Policy{}, "/article/1")
	get(t, tr, Policy{}, "/article/2")
	o.answer = answer(303, "", "Location", "/article/2")
	do(t, tr, Policy{}, http.MethodPost, "/article/1")
	o.answer = answer(200, "page", "Cache-Control", "public, max-age=600")
	for _, p := range []string{"/article/1", "/article/2"} {
		if _, _, a := get(t, tr, Policy{}, p); a.Outcome != Miss {
			t.Errorf("%s after the POST: %s", p, a.Outcome)
		}
	}
	// A failed one changes nothing.
	o.answer = answer(403, "no")
	do(t, tr, Policy{}, http.MethodDelete, "/article/1")
	o.answer = answer(200, "page", "Cache-Control", "public, max-age=600")
	if _, _, a := get(t, tr, Policy{}, "/article/1"); a.Outcome != Hit {
		t.Errorf("after a refused DELETE: %s", a.Outcome)
	}
}

// What a proxy or a client says in the headers an app routes or writes its
// links by keeps its answer apart: it poisons no one else's.
func TestKeyedHeaders(t *testing.T) {
	o := &origin{answer: func(r *http.Request) (*http.Response, error) {
		return answer(200, "link to "+r.Header.Get("X-Forwarded-Host")+r.Header.Get("X-Original-Url"), "Cache-Control", "public, max-age=600")(r)
	}}
	tr, _ := setup(o)
	get(t, tr, Policy{}, "/", "X-Forwarded-Host", "evil.example.net")
	get(t, tr, Policy{}, "/", "X-Original-Url", "/admin")
	if _, body, a := get(t, tr, Policy{}, "/", "X-Forwarded-Host", "example.com"); body != "link to example.com" || a.Outcome != Miss {
		t.Errorf("poisoned: %s %q", a.Outcome, body)
	}
	if _, body, a := get(t, tr, Policy{}, "/", "X-Forwarded-Host", "evil.example.net"); body != "link to evil.example.net" || a.Outcome != Hit {
		t.Errorf("its own: %s %q", a.Outcome, body)
	}
}

func TestCredentialHeaders(t *testing.T) {
	o := &origin{answer: answer(200, "x", "Cache-Control", "public, max-age=60")}
	tr, _ := setup(o)
	for _, h := range []string{"X-Api-Key", "X-Forwarded-User", "Remote-User", "Cf-Access-Jwt-Assertion"} {
		if _, _, a := get(t, tr, Policy{TTL: time.Hour, IgnoreCookies: true}, "/", h, "someone"); a.Reason != ReasonCredentials {
			t.Errorf("%s: %s %s", h, a.Outcome, a.Reason)
		}
	}
}

// Under ignore_cookies the upstream, asked without them, may start a
// session: its cookie would take the visitor's place.
func TestIgnoreCookiesDropsSetCookie(t *testing.T) {
	o := &origin{answer: answer(200, "x", "Set-Cookie", "PHPSESSID=new")}
	tr, _ := setup(o)
	resp, _, a := get(t, tr, Policy{TTL: time.Hour, IgnoreCookies: true}, "/a.css", "Cookie", "PHPSESSID=mine")
	if a.Reason != ReasonSetCookie || resp.Header.Get("Set-Cookie") != "" {
		t.Errorf("%s %s %v", a.Outcome, a.Reason, resp.Header)
	}
}

// A visitor that goes away while its request fills the cache is no
// failure of the upstream: no stale answer, for it or those waiting.
func TestLeaderGone(t *testing.T) {
	o := &origin{answer: answer(200, "v1", "Cache-Control", "public, max-age=10")}
	tr, c := setup(o)
	p := Policy{StaleIfError: time.Hour}
	get(t, tr, p, "/")
	c.add(time.Minute)
	o.answer = func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() }
	ctx, cancel := context.WithCancel(context.Background())
	a := &Ask{Site: "example.com", Scope: "upstream", Policy: p}
	r, _ := http.NewRequestWithContext(With(ctx, a), http.MethodGet, "http://example.com/", nil)
	go cancel()
	if _, err := tr.RoundTrip(r); err == nil || a.Outcome == Stale {
		t.Errorf("gone: %v %s", err, a.Outcome)
	}
}

// A stale answer of another coding does not hide the new one.
func TestNewerVariantWins(t *testing.T) {
	o := &origin{answer: answer(200, "plain", "Cache-Control", "public, max-age=10", "ETag", `"1"`)}
	tr, c := setup(o)
	get(t, tr, Policy{}, "/")
	c.add(time.Minute)
	o.answer = answer(200, "GZ", "Cache-Control", "public, max-age=600", "Content-Encoding", "gzip")
	get(t, tr, Policy{}, "/", "Accept-Encoding", "gzip")
	if _, body, a := get(t, tr, Policy{}, "/", "Accept-Encoding", "gzip"); a.Outcome != Hit || body != "GZ" {
		t.Errorf("%s %q", a.Outcome, body)
	}
}

func TestFarExpires(t *testing.T) {
	o := &origin{answer: answer(200, "x", "Cache-Control", "public", "Date", "Wed, 02 Dec 2026 12:00:00 GMT", "Expires", "Fri, 31 Dec 9999 23:59:59 GMT")}
	tr, _ := setup(o)
	get(t, tr, Policy{}, "/")
	if _, _, a := get(t, tr, Policy{}, "/"); a.Outcome != Hit {
		t.Errorf("%s %s", a.Outcome, a.Reason)
	}
}

func TestEventStreamNotKept(t *testing.T) {
	o := &origin{answer: answer(200, "data: 1\n\n", "Cache-Control", "public, max-age=60", "Content-Type", "text/event-stream")}
	tr, _ := setup(o)
	if _, _, a := get(t, tr, Policy{TTL: time.Hour}, "/events"); a.Reason != ReasonStream {
		t.Errorf("%s %s", a.Outcome, a.Reason)
	}
}

// Many large answers read at once to be kept stream on past the budget.
func TestFillBudget(t *testing.T) {
	s := NewStore(1<<20, 64<<10)
	if !s.reserve(s.fillBudget()) || s.reserve(1) {
		t.Fatal("budget not kept")
	}
	s.unreserve(s.fillBudget())
	o := &origin{answer: answer(200, strings.Repeat("x", 40<<10), "Cache-Control", "public, max-age=60")}
	tr := &Transport{Next: o, Store: s}
	s.reserve(s.fillBudget() - fillChunk) // others are being read
	if _, body, a := get(t, tr, Policy{}, "/"); a.Reason != ReasonBusy || len(body) != 40<<10 {
		t.Errorf("%s %s %d", a.Outcome, a.Reason, len(body))
	}
}

// An answer on its way from the upstream while a purge runs is given, not
// kept: it may be what the purge was for.
func TestPurgeWhileFetching(t *testing.T) {
	o := &origin{answer: answer(200, "old", "Cache-Control", "public, max-age=600"), gate: make(chan struct{})}
	tr, _ := setup(o)
	done := make(chan string)
	go func() {
		_, body, _ := get(t, tr, Policy{}, "/app.js")
		done <- body
	}()
	for o.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	tr.Store.Purge(func(Key) bool { return true })
	close(o.gate)
	if body := <-done; body != "old" {
		t.Fatalf("got %q", body)
	}
	if st := tr.Store.Stats(); st.Entries != 0 {
		t.Errorf("kept after the purge: %+v", st)
	}
	o.gate = nil
	o.answer = answer(200, "new", "Cache-Control", "public, max-age=600")
	if _, body, a := get(t, tr, Policy{}, "/app.js"); body != "new" || a.Outcome != Miss {
		t.Errorf("%s %q", a.Outcome, body)
	}
	if st := tr.Store.Stats(); st.Entries != 1 {
		t.Errorf("entries %+v", st)
	}
}

// SetOff (features.cache false) keeps nothing: what was kept is dropped,
// and an answer asked for before the off but fetched after it is not
// kept, so the cache on again serves nothing from before.
func TestStoreSetOff(t *testing.T) {
	o := &origin{answer: answer(200, "before-off", "Cache-Control", "public, max-age=600")}
	tr, c := setup(o)
	p := Policy{}
	get(t, tr, p, "/kept")
	if _, _, a := get(t, tr, p, "/kept"); a.Outcome != Hit {
		t.Fatalf("on: %s", a.Outcome)
	}
	var calls atomic.Int64
	tr.Store.now = func() time.Time {
		// The 2nd call is RoundTrip's, past the lookup and before the
		// fetch reads the generation: the reload turns the cache off there.
		if calls.Add(1) == 2 {
			tr.Store.SetOff(true)
		}
		return c.Now()
	}
	get(t, tr, p, "/page")
	if st := tr.Store.Stats(); st.Entries != 0 {
		t.Fatalf("kept while off: %+v", st)
	}
	tr.Store.now = c.Now
	if _, _, a := get(t, tr, p, "/page"); a.Outcome == Hit {
		t.Errorf("off: found %s", a.Outcome)
	}
	tr.Store.SetOff(false)
	for _, path := range []string{"/page", "/kept"} {
		if _, _, a := get(t, tr, p, path); a.Outcome != Miss {
			t.Errorf("on again, %s: %s", path, a.Outcome)
		}
	}
}
