package lookup

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// allowanceAPI answers every lookup with GreyNoise's rate-limit headers:
// limit a week, counting down from left, and a 429 once they are used up.
func allowanceAPI(t *testing.T, limit int, left *atomic.Int64, reset time.Time) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		n := left.Add(-1)
		h := w.Header()
		h.Set("X-Ratelimit-Limit", strconv.Itoa(limit))
		h.Set("X-Ratelimit-Reset", strconv.FormatInt(reset.Unix(), 10))
		if n < 0 {
			h.Set("X-Ratelimit-Remaining", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"plan":"community","rate-limit":"50-lookups/week","message":"You have hit your rate limit"}`))
			return
		}
		h.Set("X-Ratelimit-Remaining", strconv.FormatInt(n, 10))
		w.WriteHeader(http.StatusNotFound) // not seen: it counts all the same
		w.Write([]byte(`{"noise":false,"riot":false}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// The headers tell what is left and until when; none left stops the
// lookups until the reset, not until midnight, and a 429 says when.
func TestAllowanceFromHeaders(t *testing.T) {
	reset := time.Now().Add(72 * time.Hour).Truncate(time.Second)
	var left atomic.Int64
	left.Store(2)
	srv, hits := allowanceAPI(t, 50, &left, reset)
	c := client(t, srv, Options{Enabled: true, DailyLimit: 100, Key: "k"}, nil)
	ctx := context.Background()
	if _, err := c.Lookup(ctx, addr("198.51.100.1")); err != nil {
		t.Fatal(err)
	}
	a := c.Status().Allowance
	if a == nil || a.Limit != 50 || a.Remaining != 1 || !a.Reset.Equal(reset) {
		t.Fatalf("allowance: %+v", a)
	}
	if _, err := c.Lookup(ctx, addr("198.51.100.2")); err != nil {
		t.Fatal(err)
	}
	// Remaining 0: paused until the reset, without asking again.
	st := c.Status()
	if !st.Full || !st.Paused.Equal(reset) {
		t.Fatalf("none left: %+v", st)
	}
	before := hits.Load()
	if _, err := c.Lookup(ctx, addr("198.51.100.3")); !errors.Is(err, ErrFull) || hits.Load() != before {
		t.Fatalf("while paused: %v, %d asked", err, hits.Load()-before)
	}
	// Past midnight, still paused: the allowance is the key's, not the day's.
	c.now = func() time.Time { return time.Now().Add(30 * time.Hour) }
	if _, err := c.Lookup(ctx, addr("198.51.100.3")); !errors.Is(err, ErrFull) {
		t.Fatalf("the next day, before the reset: %v", err)
	}
	// A 429 (here: a key whose count GreyNoise kept elsewhere) pauses until
	// its reset, and says when.
	c.now = time.Now
	c2 := client(t, srv, Options{Enabled: true, DailyLimit: 100, Key: "other"}, nil)
	_, err := c2.Lookup(ctx, addr("198.51.100.4"))
	if err == nil || !c2.Status().Paused.Equal(reset) || !contains(err.Error(), reset.UTC().Format("Mon 2 Jan 15:04 UTC")) {
		t.Fatalf("429: %v, %+v", err, c2.Status())
	}
	// Another key has another allowance.
	c2.Configure(Options{Enabled: true, DailyLimit: 100, Key: "third", Endpoint: srv.URL + "/v3/community/"})
	if c2.Status().Full {
		t.Fatal("a new key is still paused")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// What is left is spread over the time until the reset: one turn per
// share, also between workers.
func TestPace(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	for _, sh := range []Shared{nil, &memShared{m: map[string]string{}, n: map[string]int64{}}} {
		a := newTest(Options{Enabled: true, DailyLimit: 100}, sh, nil)
		b := newTest(Options{Enabled: true, DailyLimit: 100}, sh, nil)
		for _, c := range []*Client[answer]{a, b} {
			c.now = func() time.Time { return now }
			// 10 left for 10 hours: one an hour.
			c.allowance.Store(&Allowance{Limit: 50, Remaining: 10, Reset: now.Add(10 * time.Hour), Seen: now})
		}
		ctx := context.Background()
		if !a.takePace(ctx, now) {
			t.Fatalf("shared %v: the first turn", sh != nil)
		}
		if a.takePace(ctx, now.Add(time.Minute)) {
			t.Errorf("shared %v: a second turn within the hour", sh != nil)
		}
		if sh != nil && b.takePace(ctx, now.Add(time.Minute)) {
			t.Error("another worker took the same hour's turn")
		}
		if !a.takePace(ctx, now.Add(61*time.Minute)) {
			t.Errorf("shared %v: no turn an hour later", sh != nil)
		}
	}
	// Without word from GreyNoise there is no pace, only the daily limit.
	c := newTest(Options{Enabled: true, DailyLimit: 100}, nil, nil)
	if !c.takePace(context.Background(), now) || !c.takePace(context.Background(), now) {
		t.Error("paced without an allowance")
	}
}

// The most suspicious client goes first; a full queue keeps the most
// suspicious ones and refuses the least in O(1).
func TestQueueOrder(t *testing.T) {
	c := newTest(Options{Enabled: true, DailyLimit: 100, MinScore: 30}, nil, nil)
	c.Consider(addr("198.51.100.1"), 40, false)
	c.Consider(addr("198.51.100.2"), 90, true)
	c.Consider(addr("198.51.100.3"), 40, false)
	c.Consider(addr("198.51.100.3"), 35, false) // a second request: more hits, the higher score kept
	got := []string{}
	for {
		a, _, ok := c.pop(time.Now())
		if !ok {
			break
		}
		got = append(got, a.String())
		c.busy = netip.Addr{}
	}
	want := []string{"198.51.100.2", "198.51.100.3", "198.51.100.1"}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("order %v, want %v", got, want)
	}
	full := newTest(Options{Enabled: true, DailyLimit: 100}, nil, nil)
	base := addr("2001:db8::1")
	for range maxQueue {
		full.Consider(base, 50, true)
		base = base.Next()
	}
	full.Consider(addr("2001:db8:1::1"), 10, true) // less suspicious than all: refused
	if _, ok := full.pending[addr("2001:db8:1::1")]; ok || full.Dropped.Load() != 1 {
		t.Fatalf("a full queue took a less suspicious client (dropped %d)", full.Dropped.Load())
	}
	full.Consider(addr("2001:db8:1::2"), 99, true) // more: one of the others goes
	if _, ok := full.pending[addr("2001:db8:1::2")]; !ok || len(full.pending) != maxQueue || full.Dropped.Load() != 2 {
		t.Fatalf("a full queue refused a more suspicious client: %d waiting, dropped %d", len(full.pending), full.Dropped.Load())
	}
	// A client waiting longer than maxWait went quiet: dropped.
	if _, _, ok := newTest(Options{Enabled: true}, nil, nil).pop(time.Now()); ok {
		t.Fatal("pop from nothing")
	}
	old := newTest(Options{Enabled: true, MinScore: 1}, nil, nil)
	old.Consider(addr("198.51.100.9"), 5, false)
	if _, _, ok := old.pop(time.Now().Add(maxWait + time.Minute)); ok {
		t.Fatal("a stale client was looked up")
	}
}

// Paused: nothing is queued, nothing waits for a lookup that cannot go.
func TestNoQueueWhilePaused(t *testing.T) {
	c := newTest(Options{Enabled: true, DailyLimit: 100}, nil, nil)
	c.pause(context.Background(), time.Now().Add(time.Hour))
	c.Consider(addr("198.51.100.1"), 99, true)
	if c.Status().Waiting != 0 {
		t.Fatal("queued while paused")
	}
}
