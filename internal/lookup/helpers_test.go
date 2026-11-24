package lookup

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"
)

// answer is what the test service says of an address.
type answer struct {
	Seen bool   `json:"seen"`
	Name string `json:"name"`
}

// testService asks as GreyNoise's community API does: GET with the address
// in the path, the key in a header.
var testService = Service[answer]{
	ID: "test", Title: "Test", Cache: 24 * time.Hour,
	Request: func(ctx context.Context, addr netip.Addr, o *Options) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", o.Endpoint+addr.String(), nil)
		if err != nil {
			return nil, err
		}
		if o.Key != "" {
			req.Header.Set("key", o.Key)
		}
		return req, nil
	},
	Read: func(status int, body []byte, _ *Options) (*answer, error) {
		var a answer
		if err := json.Unmarshal(body, &a); err != nil && status == http.StatusOK {
			return nil, errors.New("test: not JSON")
		}
		return &answer{Seen: status == http.StatusOK && a.Seen, Name: Clip(a.Name, 100)}, nil
	},
}

func newTest(opt Options, shared Shared, _ any) *Client[answer] {
	return New(testService, opt, shared, nil)
}

func client(t *testing.T, srv *httptest.Server, opt Options, shared Shared) *Client[answer] {
	t.Helper()
	opt.Endpoint = srv.URL + "/v3/community/"
	return New(testService, opt, shared, nil)
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// memShared stands in for Redis.
type memShared struct {
	mu sync.Mutex
	m  map[string]string
	n  map[string]int64
}

// Get reads a counter as Redis does, as the number it holds.
func (s *memShared) Get(_ context.Context, k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.n[k]; ok {
		return strconv.FormatInt(n, 10), nil
	}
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

// The Redis names and the JSON of a shared answer stay as they were, so
// workers of two versions keep sharing answers and counts.
func TestSharedNames(t *testing.T) {
	sh := &memShared{m: map[string]string{}, n: map[string]int64{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Ratelimit-Limit", "50")
		w.Header().Set("X-Ratelimit-Remaining", "49")
		w.Header().Set("X-Ratelimit-Reset", "3600")
		w.Write([]byte(`{"seen":true,"name":"x"}`))
	}))
	defer srv.Close()
	c := client(t, srv, Options{Enabled: true, DailyLimit: 10, Key: "k1"}, sh)
	if _, err := c.Lookup(context.Background(), addr("203.0.113.7")); err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC().Format("2006-01-02")
	var e struct {
		R  answer    `json:"r"`
		At time.Time `json:"at"`
	}
	if err := json.Unmarshal([]byte(sh.m["test:203.0.113.7"]), &e); err != nil || !e.R.Seen || e.At.IsZero() {
		t.Errorf("the shared answer: %q", sh.m["test:203.0.113.7"])
	}
	if sh.n["test:day:"+day] != 1 {
		t.Errorf("the day's count: %v", sh.n)
	}
	found := false
	for k := range sh.m {
		found = found || len(k) > len("test:allowance:") && k[:len("test:allowance:")] == "test:allowance:"
	}
	if !found {
		t.Errorf("the allowance under its key's tag: %v", sh.m)
	}
}
