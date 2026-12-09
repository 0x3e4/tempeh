package cache

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// openOn asks tr for site's path and leaves the body unread, as a client
// that reads slowly would.
func openOn(t *testing.T, tr *Transport, site, method, path string, header ...string) (*http.Response, *Ask) {
	t.Helper()
	a := &Ask{Site: site, Scope: "upstream"}
	r, _ := http.NewRequestWithContext(With(context.Background(), a), method, "http://"+site+path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	resp, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp, a
}

// unsized is an answer of n bytes without a Content-Length.
func unsized(n int, header ...string) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		for i := 0; i+1 < len(header); i += 2 {
			h.Add(header[i], header[i+1])
		}
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", n))),
			ContentLength: -1, Request: r}, nil
	}
}

// Answers read to be kept but not kept (too large, here) hold their room
// in the fill budget until the client has them: many slow clients make
// the next ones stream on, and cannot hold more than the budget.
func TestHeldBodiesStayInBudget(t *testing.T) {
	s := NewStore(4<<20, 1<<20)
	tr := &Transport{Next: &origin{answer: unsized(3<<19, "Cache-Control", "public, max-age=600")}, Store: s}
	var held []*http.Response
	reasons := map[string]int{}
	for i := range 16 {
		resp, a := openOn(t, tr, "example.com", http.MethodGet, fmt.Sprintf("/big.js?v=%d", i))
		held = append(held, resp)
		reasons[a.Reason]++
		if f := s.filling.Load(); f > s.fillBudget() {
			t.Fatalf("after %d: %d held, budget %d", i, f, s.fillBudget())
		}
	}
	if s.filling.Load() == 0 || reasons[ReasonBusy] == 0 {
		t.Fatalf("held %d, reasons %v: the budget does not hold what slow clients read", s.filling.Load(), reasons)
	}
	// Read past what was read into the budget, not yet closed: the room
	// goes back, not held for the rest of a long download.
	before := s.filling.Load()
	if b, _ := io.ReadAll(held[0].Body); len(b) != 3<<19 {
		t.Errorf("a body of %d bytes", len(b))
	}
	if s.filling.Load() >= before {
		t.Errorf("still %d held once its part was read, %d before", s.filling.Load(), before)
	}
	for _, resp := range held {
		if b, _ := io.ReadAll(resp.Body); resp != held[0] && len(b) != 3<<19 {
			t.Errorf("a body of %d bytes", len(b))
		}
		resp.Body.Close()
	}
	if f := s.filling.Load(); f != 0 {
		t.Errorf("%d still held once read", f)
	}
}

// Kept answers that the store pushes out while clients still read them
// count until read: with what is kept, they stay within the store's
// bounds, and the store keeps less meanwhile.
func TestEvictedBodiesCount(t *testing.T) {
	s := NewStore(4<<20, 1<<20)
	body := strings.Repeat("y", 900<<10)
	tr := &Transport{Next: &origin{answer: answer(200, body, "Cache-Control", "public, max-age=600")}, Store: s}
	var held []*http.Response
	for i := range 16 {
		resp, _ := openOn(t, tr, "example.com", http.MethodGet, fmt.Sprintf("/app.js?v=%d", i))
		held = append(held, resp)
		st := s.Stats()
		if st.Bytes+st.Delivering > st.Max {
			t.Fatalf("after %d: kept %d and read %d, past %d", i, st.Bytes, st.Delivering, st.Max)
		}
		if f := s.filling.Load(); f > s.fillBudget() {
			t.Fatalf("after %d: %d in the fill budget %d", i, f, s.fillBudget())
		}
	}
	if st := s.Stats(); st.Delivering == 0 {
		t.Fatalf("nothing counted while read: %+v", st)
	}
	for _, resp := range held {
		if b, _ := io.ReadAll(resp.Body); len(b) != len(body) {
			t.Errorf("a body of %d bytes", len(b))
		}
		resp.Body.Close()
	}
	if st := s.Stats(); st.Delivering != 0 || s.filling.Load() != 0 {
		t.Errorf("still counted once read: %+v, filling %d", st, s.filling.Load())
	}
}

// What gives no body, or closes it itself, counts nothing afterwards: a
// HEAD, a 304 for the client's own conditions, a body closed unread.
func TestReadersReleased(t *testing.T) {
	o := &origin{answer: answer(200, "kept", "Cache-Control", "public, max-age=600", "ETag", `"v1"`)}
	tr, _ := setup(o)
	get(t, tr, Policy{}, "/app.js")
	do(t, tr, Policy{}, http.MethodHead, "/app.js")
	if resp, _, _ := get(t, tr, Policy{}, "/app.js", "If-None-Match", `"v1"`); resp.StatusCode != http.StatusNotModified {
		t.Fatalf("status %d", resp.StatusCode)
	}
	open, _ := openOn(t, tr, "example.com", http.MethodGet, "/app.js")
	tr.Store.Purge(func(Key) bool { return true })
	if st := tr.Store.Stats(); st.Delivering != int64(len("kept")) {
		t.Fatalf("an open body out of the store: %+v", st)
	}
	open.Body.Close()
	open.Body.Close() // twice: counted once
	if st := tr.Store.Stats(); st.Delivering != 0 {
		t.Errorf("counted after close: %+v", st)
	}
}

// gated answers every request at once but a GET of path, which waits for
// gate.
type gated struct {
	path string
	gate chan struct{}
	body string
}

func (g *gated) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet && r.URL.Path == g.path {
		<-g.gate
	}
	return answer(200, g.body, "Cache-Control", "public, max-age=600")(r)
}

// A request that changes something drops what is kept of its address and
// keeps none of what is on its way to it, and nothing else: answers of
// other addresses and sites on their way are still kept, and the store is
// not purged.
func TestInvalidateIsLocal(t *testing.T) {
	fill := func(tr *Transport, path string) chan struct{} {
		done := make(chan struct{})
		go func() {
			resp, _ := openOn(t, tr, "example.com", http.MethodGet, path)
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			close(done)
		}()
		return done
	}
	waitFlight := func(s *Store) {
		for {
			s.mu.Lock()
			n := len(s.flights)
			s.mu.Unlock()
			if n > 0 {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
	post := func(tr *Transport, site, path string) {
		resp, a := openOn(t, tr, site, http.MethodPost, path)
		resp.Body.Close()
		if a.Outcome != Bypass {
			t.Fatalf("POST: %s", a.Outcome)
		}
	}

	t.Run("elsewhere", func(t *testing.T) {
		g := &gated{path: "/app.js", gate: make(chan struct{}), body: "js"}
		tr := &Transport{Next: g, Store: NewStore(1<<20, 64<<10)}
		gen := tr.Store.Generation()
		done := fill(tr, "/app.js")
		waitFlight(tr.Store)
		post(tr, "other.example.com", "/app.js")
		post(tr, "example.com", "/form")
		close(g.gate)
		<-done
		if st := tr.Store.Stats(); st.Entries != 1 || tr.Store.Generation() != gen {
			t.Errorf("a POST elsewhere stopped the fill: %+v, generation %d to %d", st, gen, tr.Store.Generation())
		}
	})
	t.Run("its address on its way", func(t *testing.T) {
		g := &gated{path: "/app.js", gate: make(chan struct{}), body: "js"}
		tr := &Transport{Next: g, Store: NewStore(1<<20, 64<<10)}
		done := fill(tr, "/app.js")
		waitFlight(tr.Store)
		post(tr, "example.com", "/app.js")
		close(g.gate)
		<-done
		if st := tr.Store.Stats(); st.Entries != 0 || st.Delivering != 0 {
			t.Errorf("kept what was on its way before the POST: %+v", st)
		}
	})
	t.Run("kept", func(t *testing.T) {
		g := &gated{gate: make(chan struct{}), body: "page"}
		tr := &Transport{Next: g, Store: NewStore(1<<20, 64<<10)}
		for _, p := range []string{"/a", "/b", "/a?x=1"} {
			resp, _ := openOn(t, tr, "example.com", http.MethodGet, p)
			resp.Body.Close()
		}
		post(tr, "example.com", "/a")
		_, _, a := do(t, tr, Policy{}, http.MethodGet, "/a")
		_, _, b := do(t, tr, Policy{}, http.MethodGet, "/b")
		_, _, q := do(t, tr, Policy{}, http.MethodGet, "/a?x=1")
		if a.Outcome != Miss || b.Outcome != Hit || q.Outcome != Hit {
			t.Errorf("after POST /a: /a %s, /b %s, /a?x=1 %s", a.Outcome, b.Outcome, q.Outcome)
		}
		if n := len(tr.Store.addrs); n != 3 {
			t.Errorf("%d addresses indexed, want 3", n)
		}
	})
}
