package state

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
)

func sharedTracker(now *time.Time) *Tracker {
	t := NewTracker(1000, time.Minute)
	t.now = func() time.Time { return *now }
	t.Share()
	return t
}

// exchange hands every entry a exports to b, as the cluster would.
func exchange(a, b interface {
	Export(time.Time) []cluster.Entry
	Import(string, [][]byte, int64, time.Time)
}, now time.Time) []cluster.Entry {
	es := a.Export(now)
	for _, e := range es {
		var vals [][]byte
		if e.Value != nil {
			vals = [][]byte{e.Value}
		}
		b.Import(e.Key, vals, e.Reset, now)
	}
	return es
}

func TestTrackerShare(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	a, b := sharedTracker(&now), sharedTracker(&now)
	ip := netip.MustParseAddr("192.0.2.7")
	for i := range 30 {
		a.ObserveRequest(ip, fmt.Sprintf("/p%d", i), 1)
	}
	a.ObserveResponse(ip, 429, 40, 0, time.Minute)
	if es := exchange(a, b, now); len(es) != 1 || es[0].Key != "192.0.2.7" {
		t.Fatalf("export: %+v", es)
	}
	if es := a.Export(now); len(es) != 0 {
		t.Errorf("exported again without a change: %d", len(es))
	}

	// b sees what a counted, on top of its own.
	st := b.ObserveRequest(ip, "/elsewhere", 1)
	if st.Rate1m != 31 || st.Penalty != 40 || st.Errors1m != 1 {
		t.Errorf("b sees %+v", st)
	}
	// Linear counting in 256 bits, with a seed of its own each run: for 31
	// paths the estimate's standard error is about 1.4, so ±5 is 3.5σ
	// (±3 failed about one run in thirty).
	if st.DistinctPaths1m < 26 || st.DistinctPaths1m > 36 {
		t.Errorf("distinct paths %d, want about 31", st.DistinctPaths1m)
	}
	// a asked the client to wait a minute: on b it is early too.
	if st.EarlyRetries1m != 1 {
		t.Errorf("early retries on b: %d", st.EarlyRetries1m)
	}
	if p := b.ObserveResponse(ip, 403, 10, 0, 0); p != 50 {
		t.Errorf("penalty on b after its own: %v, want 50", p)
	}

	// An operator forgives the client on b; a forgets its penalty too.
	now = now.Add(time.Second)
	b.Forgive(ip)
	exchange(b, a, now)
	if st, _ := a.Lookup(ip); st.Penalty != 0 {
		t.Errorf("penalty on a after b forgave: %v", st.Penalty)
	}
	// A penalty after the reset counts again.
	now = now.Add(time.Second)
	if p := a.ObserveResponse(ip, 403, 5, 0, 0); p != 5 {
		t.Errorf("penalty after the reset: %v, want 5", p)
	}
}

func TestTrackerShareAges(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	a, b := sharedTracker(&now), sharedTracker(&now)
	ip := netip.MustParseAddr("2001:db8::1")
	for range 10 {
		a.ObserveRequest(ip, "/", 1)
	}
	es := exchange(a, b, now)
	if es[0].Key != "2001:db8::" {
		t.Errorf("key %q, want the /64", es[0].Key)
	}
	if es[0].Until.Before(now.Add(time.Minute)) {
		t.Errorf("until %v: too soon", es[0].Until)
	}
	// Three minutes later what a counted is gone, as it would be on a.
	now = now.Add(3 * time.Minute)
	if st := b.ObserveRequest(ip, "/", 1); st.Rate1m != 1 {
		t.Errorf("rate %d after three minutes, want 1", st.Rate1m)
	}
}

func TestTrackerImportUnknown(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	a, b := sharedTracker(&now), sharedTracker(&now)
	ip := netip.MustParseAddr("198.51.100.4")
	a.ObserveRequest(ip, "/", 1)
	exchange(a, b, now)
	// Lookup (ctl client) shows a client only another worker saw.
	if st, ok := b.Lookup(ip); !ok || st.Rate1m != 1 {
		t.Errorf("lookup on b: %+v %v", st, ok)
	}
	// Garbage from another worker is ignored.
	b.Import("198.51.100.5", [][]byte{[]byte("nonsense")}, 0, now)
	if st, _ := b.Lookup(netip.MustParseAddr("198.51.100.5")); st.Rate1m != 0 {
		t.Errorf("garbage counted: %+v", st)
	}
	b.Import("not an address", nil, 0, now)
}

func TestRatesShare(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	a, b := NewRates(100), NewRates(100)
	a.now = func() time.Time { return now }
	b.now = a.now
	a.Share()
	b.Share()
	for range 5 {
		a.Add("op")
	}
	b.Add("op")
	exchange(a, b, now)
	if n := b.Add("op"); n != 7 {
		t.Errorf("rate on b: %d, want 7", n)
	}
	if es := b.Export(now); len(es) != 1 {
		t.Errorf("b exports %d", len(es))
	}
}

// Regression: the same paths on two workers are the same paths, not twice
// as many.
func TestTrackerSharePathsMerge(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	a, b := sharedTracker(&now), sharedTracker(&now)
	ip := netip.MustParseAddr("192.0.2.8")
	for i := range 15 {
		a.ObserveRequest(ip, fmt.Sprintf("/p%d", i), 1)
		b.ObserveRequest(ip, fmt.Sprintf("/p%d", i), 1)
	}
	exchange(a, b, now)
	if st, _ := b.Lookup(ip); st.Rate1m != 30 || st.DistinctPaths1m < 13 || st.DistinctPaths1m > 17 {
		t.Errorf("15 paths on two workers: %+v", st)
	}
}

// A worker whose clock runs ahead must not make a penalty grow.
func TestTrackerImportFuturePenalty(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	a := sharedTracker(&now)
	ip := netip.MustParseAddr("192.0.2.9")
	a.ObserveRequest(ip, "/", 1)
	c := client{penalty: 10, penaltyAt: now.Add(10 * time.Hour).UnixNano()}
	c.minute = now.Unix() / 60
	a.Import(ip.String(), [][]byte{encodeClient(&c)}, 0, now)
	if st, _ := a.Lookup(ip); st.Penalty > 10 {
		t.Errorf("penalty from the future: %v", st.Penalty)
	}
}

// memStore is a Store in memory. Like cluster.Set, a version that is not
// there yet (0) starts at a random number. Safe for the goroutine that
// removes expired blocklist entries; tests that set m or ver directly do
// so while nothing else runs.
type memStore struct {
	mu  sync.Mutex
	m   map[string]string
	ver int64
}

func (s *memStore) Load() (map[string]string, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.m), s.ver, nil
}
func (s *memStore) Version() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ver, nil
}
func (s *memStore) Put(p ...string) error {
	if len(p) == 0 {
		return nil // as cluster.Set: no write
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i+1 < len(p); i += 2 {
		s.m[p[i]] = p[i+1]
	}
	s.bump()
	return nil
}
func (s *memStore) Delete(f ...string) error {
	if len(f) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range f {
		delete(s.m, k)
	}
	s.bump()
	return nil
}
func (s *memStore) DeleteIf(p ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for i := 0; i+1 < len(p); i += 2 {
		if got, ok := s.m[p[i]]; ok && got == p[i+1] {
			delete(s.m, p[i])
			n++
		}
	}
	if n > 0 {
		s.bump()
	}
	return nil
}
func (s *memStore) bump() {
	if s.ver == 0 {
		s.ver = 1<<40 + rand.Int64N(1<<61)
	}
	s.ver++
}
func (s *memStore) IncrBy(string, int64) error { return nil }

// Regression: only what a worker's escalation makes is taken from the
// store; a 0.0.0.0/0 there would block everyone on every host.
func TestBlocklistImportOnlyEscalations(t *testing.T) {
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	entry := func(p string) string {
		return `{"prefix":"` + p + `","expires":"` + exp + `","source":"reputation"}`
	}
	st := &memStore{ver: 1, m: map[string]string{
		"0.0.0.0/0":       entry("0.0.0.0/0"),
		"::/0":            entry("::/0"),
		"10.0.0.0/8":      entry("10.0.0.0/8"),
		"2001:db8::/48":   entry("2001:db8::/48"),
		"192.0.2.1/32":    entry("192.0.2.2/32"), // field and entry disagree
		"198.51.100.7/32": entry("198.51.100.7/32"),
		"2001:db8:1::/64": entry("2001:db8:1::/64"),
	}}
	b := NewBlocklist(100)
	b.Share(st)
	if err := b.Exchange(); err != nil {
		t.Fatal(err)
	}
	_, es, _ := b.Snapshot()
	var got []string
	for _, e := range es {
		got = append(got, e.Prefix.String())
	}
	if fmt.Sprint(got) != "[198.51.100.7/32 2001:db8:1::/64]" {
		t.Errorf("imported %v", got)
	}
}
