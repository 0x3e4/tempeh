package greynoise

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fake is GreyNoise's community API as the tests need it.
func fake(t *testing.T, hits *atomic.Int64, keys *sync.Map) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if keys != nil {
			keys.Store(r.Header.Get("key"), true)
		}
		switch strings.TrimPrefix(r.URL.Path, "/v3/community/") {
		case "203.0.113.7":
			w.Write([]byte(`{"ip":"203.0.113.7","noise":true,"riot":false,"classification":"malicious","name":"unknown\u0007 scanner","link":"https://viz.greynoise.io/ip/203.0.113.7"}`))
		case "198.51.100.9":
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"ip":"198.51.100.9","noise":false,"riot":false,"message":"IP not observed scanning the internet or contained in RIOT data set."}`))
		case "192.0.2.44":
			w.WriteHeader(http.StatusTooManyRequests)
		case "192.0.2.55":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.Write([]byte(`{"noise":false,"riot":true,"classification":"benign","name":"Example CDN"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func client(t *testing.T, srv *httptest.Server, opt Options, shared Shared) *Client {
	t.Helper()
	opt.Endpoint = srv.URL + "/v3/community/"
	return New(opt, shared, nil)
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestLookable(t *testing.T) {
	for s, want := range map[string]bool{
		"203.0.113.7": true, "2001:db8::1": true, "::ffff:203.0.113.7": true,
		"10.0.0.1": false, "192.168.1.1": false, "100.64.1.1": false, "127.0.0.1": false,
		"::1": false, "fc00::1": false, "fe80::1": false, "224.0.0.1": false,
	} {
		if got := Lookable(addr(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

func TestLookups(t *testing.T) {
	var hits atomic.Int64
	keys := &sync.Map{}
	srv := fake(t, &hits, keys)
	c := client(t, srv, Options{Enabled: true, DailyLimit: 10, MinScore: 30, Key: "gn-key"}, nil)
	ctx := context.Background()

	r, err := c.Lookup(ctx, addr("203.0.113.7"))
	if err != nil || !r.Seen || r.Classification != "malicious" || !r.Noise || r.RIOT || r.Name != "unknown scanner" {
		t.Fatalf("malicious: %+v %v", r, err)
	}
	if _, ok := keys.Load("gn-key"); !ok {
		t.Error("the key was not sent")
	}
	if r, err := c.Lookup(ctx, addr("198.51.100.9")); err != nil || r.Seen || r.Classification != "" {
		t.Errorf("never seen: %+v %v", r, err)
	}
	if k := c.Known(addr("203.0.113.7")); k == nil || k.Classification != "malicious" {
		t.Errorf("known after a lookup: %+v", k)
	}
	if _, err := c.Lookup(ctx, addr("10.0.0.1")); err == nil {
		t.Error("a private address was looked up")
	}
	if _, err := c.Lookup(ctx, addr("192.0.2.55")); err == nil || strings.Contains(err.Error(), "gn-key") || !strings.Contains(err.Error(), "key was refused") {
		t.Errorf("a refused key: %v", err)
	}
	if st := c.Status(); st.LastFailure == nil || st.Looked != 2 || st.Cached != 2 {
		t.Errorf("status: %+v", st)
	}
	// GreyNoise's own limit: nothing more today.
	if _, err := c.Lookup(ctx, addr("192.0.2.44")); err == nil || !c.Status().Full {
		t.Errorf("429: %v, %+v", err, c.Status())
	}
	before := hits.Load()
	if _, err := c.Lookup(ctx, addr("192.0.2.66")); !errors.Is(err, ErrFull) || hits.Load() != before {
		t.Errorf("past GreyNoise's limit: %v, %d asked", err, hits.Load()-before)
	}
	// A day later it starts again.
	c.SetNow(func() time.Time { return time.Now().Add(25 * time.Hour) })
	if _, err := c.Lookup(ctx, addr("192.0.2.66")); err != nil {
		t.Errorf("the next day: %v", err)
	}
	// An answer older than the cache keeps is not known any more.
	c.SetNow(func() time.Time { return time.Now().Add(50 * time.Hour) })
	if c.Known(addr("203.0.113.7")) != nil {
		t.Error("an old answer is still known")
	}
}

// Only what tempeh found suspicious is queued, and the queue looks it up.
func TestConsider(t *testing.T) {
	var hits atomic.Int64
	srv := fake(t, &hits, nil)
	c := client(t, srv, Options{Enabled: true, DailyLimit: 10, MinScore: 30}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)

	c.Consider(addr("192.0.2.10"), 10, false) // let through, little score
	c.Consider(addr("10.0.0.5"), 90, true)    // private
	c.Consider(addr("203.0.113.7"), 0, true)  // blocked
	c.Consider(addr("203.0.113.7"), 0, true)  // once is enough
	for range 300 {
		if c.Known(addr("203.0.113.7")) != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c.Known(addr("203.0.113.7")) == nil {
		t.Fatal("the blocked client was not looked up")
	}
	time.Sleep(50 * time.Millisecond)
	if hits.Load() != 1 || c.Known(addr("192.0.2.10")) != nil {
		t.Errorf("%d lookups; the quiet client known: %v", hits.Load(), c.Known(addr("192.0.2.10")))
	}

	// Off: nothing is known or queued.
	c.Configure(Options{Enabled: false, DailyLimit: 10, Endpoint: srv.URL + "/v3/community/"})
	if c.Known(addr("203.0.113.7")) != nil {
		t.Error("known while off")
	}
	c.Consider(addr("198.51.100.9"), 99, true)
	if c.Status().Waiting != 0 {
		t.Error("queued while off")
	}
	var none *Client
	none.Consider(addr("203.0.113.7"), 99, true)
	if none.Known(addr("203.0.113.7")) != nil {
		t.Error("a nil client knows something")
	}
}

// memShared stands in for Redis.
type memShared struct {
	mu sync.Mutex
	m  map[string]string
	n  map[string]int64
}

func (s *memShared) Get(_ context.Context, k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[k], nil
}

func (s *memShared) PutFor(_ context.Context, k, v string, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}

func (s *memShared) Incr(_ context.Context, k string, _ time.Duration) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n[k]++
	return s.n[k], nil
}

// Workers share the answers and the daily count: an address is asked about
// once between them, and the limit is theirs together.
func TestShared(t *testing.T) {
	var hits atomic.Int64
	srv := fake(t, &hits, nil)
	sh := &memShared{m: map[string]string{}, n: map[string]int64{}}
	a := client(t, srv, Options{Enabled: true, DailyLimit: 2}, sh)
	b := client(t, srv, Options{Enabled: true, DailyLimit: 2}, sh)
	ctx := context.Background()
	if _, err := a.Lookup(ctx, addr("203.0.113.7")); err != nil {
		t.Fatal(err)
	}
	if r, err := b.Lookup(ctx, addr("203.0.113.7")); err != nil || r.Classification != "malicious" || hits.Load() != 1 {
		t.Fatalf("b took a's answer: %+v %v, %d asked", r, err, hits.Load())
	}
	if _, err := b.Lookup(ctx, addr("198.51.100.9")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Lookup(ctx, addr("192.0.2.77")); !errors.Is(err, ErrFull) {
		t.Errorf("the third lookup of the two workers: %v", err)
	}
}

// Used up, the error names GreyNoise, as the dashboard's check shows it,
// and is still ErrFull.
func TestErrFullNamesGreyNoise(t *testing.T) {
	c := New(Options{Enabled: true, DailyLimit: 0}, nil, nil)
	_, err := c.Lookup(context.Background(), addr("203.0.113.7"))
	if !errors.Is(err, ErrFull) || !strings.Contains(err.Error(), "GreyNoise's allowance") {
		t.Fatalf("%v", err)
	}
}
