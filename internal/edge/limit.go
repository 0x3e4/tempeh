package edge

import (
	"hash/maphash"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// inflight counts concurrent requests per client so one client cannot hold
// an unbounded number of upstream connections.
type inflight struct {
	max    int
	seed   maphash.Seed
	shards [64]struct {
		mu sync.Mutex
		m  map[netip.Addr]int
	}
}

func newInflight(max int) *inflight {
	l := &inflight{max: max, seed: maphash.MakeSeed()}
	for i := range l.shards {
		l.shards[i].m = make(map[netip.Addr]int)
	}
	return l
}

func (l *inflight) shard(k netip.Addr) *struct {
	mu sync.Mutex
	m  map[netip.Addr]int
} {
	b := k.As16()
	return &l.shards[maphash.Bytes(l.seed, b[:])%uint64(len(l.shards))]
}

// acquire reserves a slot for the client; false means it is at the limit.
// Every successful acquire must be paired with release.
func (l *inflight) acquire(a netip.Addr) bool {
	if l.max <= 0 || !a.IsValid() {
		return true
	}
	k := state.Key(a)
	s := l.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[k] >= l.max {
		return false
	}
	s.m[k]++
	return true
}

func (l *inflight) release(a netip.Addr) {
	if l.max <= 0 || !a.IsValid() {
		return
	}
	k := state.Key(a)
	s := l.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[k] <= 1 {
		delete(s.m, k) // keeps the map as small as the set of active clients
	} else {
		s.m[k]--
	}
}

// retryAfter is how long a 429 or 503 asks the client to wait, from its
// Retry-After: seconds or an HTTP date. Other statuses ask nothing.
func retryAfter(status int, v string, now time.Time) time.Duration {
	if status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable || v == "" {
		return 0
	}
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		return time.Duration(max(n, 0)) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}
