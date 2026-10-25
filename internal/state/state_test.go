package state

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestTrackerCounts(t *testing.T) {
	tr := NewTracker(1000, time.Minute)
	now := time.Unix(1_700_000_000, 0) // 20s into a minute
	tr.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.1")

	var s Stats
	for i := 0; i < 50; i++ {
		s = tr.ObserveRequest(ip, fmt.Sprintf("/p%d", i))
	}
	if s.Rate1m != 50 {
		t.Errorf("rate = %d", s.Rate1m)
	}
	if s.DistinctPaths1m < 40 || s.DistinctPaths1m > 60 {
		t.Errorf("distinct paths estimate = %d, want ~50", s.DistinctPaths1m)
	}
	tr.ObserveResponse(ip, 404, 40)
	s, _ = tr.Lookup(ip)
	if s.NotFound1m != 1 || s.Errors1m != 1 || s.Penalty != 40 {
		t.Errorf("after 404: %+v", s)
	}

	now = now.Add(time.Minute) // one half-life later, next minute
	s, _ = tr.Lookup(ip)
	if s.Penalty != 20 {
		t.Errorf("penalty after one half-life = %v, want 20", s.Penalty)
	}
	if s.Rate1m <= 0 || s.Rate1m >= 50 {
		t.Errorf("sliding rate = %d, want between 0 and 50", s.Rate1m)
	}
}

func TestTrackerIPv6Prefix(t *testing.T) {
	tr := NewTracker(1000, time.Minute)
	tr.ObserveRequest(netip.MustParseAddr("2001:db8::1"), "/")
	s := tr.ObserveRequest(netip.MustParseAddr("2001:db8::ffff"), "/")
	if s.Rate1m != 2 {
		t.Errorf("same /64 should share counters, rate = %d", s.Rate1m)
	}
}

func TestTrackerBounded(t *testing.T) {
	tr := NewTracker(numShards*10, time.Minute)
	for i := 0; i < 100_000; i++ {
		tr.ObserveRequest(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), "/")
	}
	if n := tr.Len(); n > numShards*10 {
		t.Fatalf("tracker grew to %d clients", n)
	}
}

func TestBans(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bans.json")
	b, err := NewBans(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Add("cidr", "198.51.100.0/24", "scanner", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Add("ja4", "t13d1516h2_aaa_bbb", "", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Add("ip", "nope", "", 0); err == nil {
		t.Fatal("invalid ip accepted")
	}
	if b.Match(netip.MustParseAddr("198.51.100.7"), "") == nil {
		t.Error("cidr ban did not match")
	}
	if b.Match(netip.MustParseAddr("203.0.113.1"), "t13d1516h2_aaa_bbb") == nil {
		t.Error("ja4 ban did not match")
	}
	if b.Match(netip.MustParseAddr("203.0.113.1"), "other") != nil {
		t.Error("unexpected match")
	}

	// Reload from disk.
	b2, err := NewBans(file)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(b2.List()); got != 2 {
		t.Fatalf("reloaded %d bans", got)
	}
	b2.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if got := len(b2.List()); got != 1 {
		t.Fatalf("expired ban not pruned: %d", got)
	}
}

func TestBlocklist(t *testing.T) {
	b := NewBlocklist(2)
	now := time.Unix(1_700_000_000, 0)
	b.now = func() time.Time { return now }
	p1 := KernelPrefix(netip.MustParseAddr("198.51.100.7"))
	p6 := KernelPrefix(netip.MustParseAddr("2001:db8:1:2::99"))
	if p1.String() != "198.51.100.7/32" || p6.String() != "2001:db8:1:2::/64" {
		t.Fatalf("kernel prefixes %s %s", p1, p6)
	}

	v0, _, ch := b.Snapshot()
	b.Add(p1, 10*time.Minute, "x")
	select {
	case <-ch:
	default:
		t.Fatal("Add did not signal a change")
	}
	v1, entries, _ := b.Snapshot()
	if v1 == v0 || len(entries) != 1 {
		t.Fatalf("version %d->%d, entries %v", v0, v1, entries)
	}

	// Re-adding with almost the same expiry is not a change (no churn).
	now = now.Add(time.Second)
	b.Add(p1, 10*time.Minute, "x")
	if v, _, _ := b.Snapshot(); v != v1 {
		t.Error("tiny extension bumped the version")
	}

	// Capacity: the entry expiring soonest makes room.
	b.Add(p6, time.Hour, "y")
	b.Add(KernelPrefix(netip.MustParseAddr("203.0.113.1")), 2*time.Hour, "z")
	if _, entries, _ := b.Snapshot(); len(entries) != 2 || entries[0].Prefix == p1 || entries[1].Prefix == p1 {
		t.Errorf("eviction kept the wrong entries: %v", entries)
	}

	// Expired entries disappear.
	now = now.Add(3 * time.Hour)
	if _, entries, _ := b.Snapshot(); len(entries) != 0 {
		t.Errorf("expired entries returned: %v", entries)
	}
}
