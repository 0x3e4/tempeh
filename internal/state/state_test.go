package state

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

func TestTrackerCounts(t *testing.T) {
	tr := NewTracker(1000, time.Minute)
	now := time.Unix(1_700_000_000, 0) // 20s into a minute
	tr.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.1")

	var s Stats
	for i := 0; i < 50; i++ {
		s = tr.ObserveRequest(ip, fmt.Sprintf("/p%d", i), 1)
	}
	if s.Rate1m != 50 {
		t.Errorf("rate = %d", s.Rate1m)
	}
	if s.DistinctPaths1m < 40 || s.DistinctPaths1m > 60 {
		t.Errorf("distinct paths estimate = %d, want ~50", s.DistinctPaths1m)
	}
	tr.ObserveResponse(ip, 404, 40, 0, 0)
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
	tr.ObserveRequest(netip.MustParseAddr("2001:db8::1"), "/", 1)
	s := tr.ObserveRequest(netip.MustParseAddr("2001:db8::ffff"), "/", 1)
	if s.Rate1m != 2 {
		t.Errorf("same /64 should share counters, rate = %d", s.Rate1m)
	}
}

func TestTrackerBounded(t *testing.T) {
	tr := NewTracker(numShards*10, time.Minute)
	for i := 0; i < 100_000; i++ {
		tr.ObserveRequest(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), "/", 1)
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
	if b.Match(Identity{Addr: netip.MustParseAddr("198.51.100.7")}) == nil {
		t.Error("cidr ban did not match")
	}
	if b.Match(Identity{Addr: netip.MustParseAddr("203.0.113.1"), JA4: "t13d1516h2_aaa_bbb"}) == nil {
		t.Error("ja4 ban did not match")
	}
	if b.Match(Identity{Addr: netip.MustParseAddr("203.0.113.1"), JA4: "other"}) != nil {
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

// Two workers sharing a ban file: each sees the other's changes, nothing
// written by one is lost by the other, and hits add up.
func TestBansShared(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bans.json")
	a, err := NewBans(file)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBans(file)
	if err != nil {
		t.Fatal(err)
	}
	changes := 0
	b.OnChange = func() { changes++ }

	ban1, err := a.Add("ip", "198.51.100.7", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	// b has not refreshed yet, but adds on top of the file, not its memory.
	if _, err := b.Add("cidr", "203.0.113.0/24", "", 0); err != nil {
		t.Fatal(err)
	}
	if b.Match(Identity{Addr: netip.MustParseAddr("198.51.100.7")}) == nil {
		t.Error("b's change did not include a's ban")
	}
	if err := a.Refresh(); err != nil {
		t.Fatal(err)
	}
	if len(a.List()) != 2 {
		t.Fatalf("a sees %d bans after refresh", len(a.List()))
	}

	// Hits counted on both workers end up in the file (b matched once above).
	a.Match(Identity{Addr: netip.MustParseAddr("198.51.100.7")})
	b.Match(Identity{Addr: netip.MustParseAddr("198.51.100.7")})
	b.Match(Identity{Addr: netip.MustParseAddr("198.51.100.7")})
	if err := a.FlushHits(); err != nil {
		t.Fatal(err)
	}
	if err := b.FlushHits(); err != nil {
		t.Fatal(err)
	}
	a.Refresh()
	for _, ban := range a.List() {
		if ban.ID == ban1.ID && ban.Hits != 4 {
			t.Errorf("hits %d, want 4", ban.Hits)
		}
	}

	// A removal on one worker reaches the other.
	before := changes
	if ok, err := a.Remove(ban1.ID); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if err := b.Refresh(); err != nil {
		t.Fatal(err)
	}
	if b.Match(Identity{Addr: netip.MustParseAddr("198.51.100.7")}) != nil || changes == before {
		t.Error("b still bans the removed address, or did not signal the change")
	}
	// Nothing changed: a refresh is a no-op.
	before = changes
	b.Refresh()
	if changes != before {
		t.Error("refresh without a change signalled one")
	}
}

func TestRuleModesShared(t *testing.T) {
	file := filepath.Join(t.TempDir(), "modes.json")
	a, _ := NewRuleModes(file)
	b, _ := NewRuleModes(file)
	if err := a.Set("r1", engine.ModeEnforce); err != nil {
		t.Fatal(err)
	}
	if err := b.Set("r2", engine.ModeOff); err != nil {
		t.Fatal(err)
	}
	if got := b.All(); got["r1"] != engine.ModeEnforce || got["r2"] != engine.ModeOff {
		t.Fatalf("b lost a's override: %v", got)
	}
	changed, err := a.Refresh()
	if err != nil || !changed || a.All()["r2"] != engine.ModeOff {
		t.Fatalf("a refresh: %v %v %v", changed, err, a.All())
	}
	if changed, _ := a.Refresh(); changed {
		t.Error("second refresh reported a change")
	}
	// Writing the same content again is no change for the rules.
	if err := b.Set("r2", engine.ModeOff); err != nil {
		t.Fatal(err)
	}
	if changed, _ := a.Refresh(); changed {
		t.Error("an identical file reported a change")
	}
}

func TestRates(t *testing.T) {
	now := time.Unix(6000, 0) // the start of a minute
	r := NewRates(2)
	r.now = func() time.Time { return now }
	for i := 0; i < 10; i++ {
		r.Add("a")
	}
	now = now.Add(90 * time.Second) // half way through the next minute
	if got := r.Add("a"); got != 1+5 {
		t.Fatalf("got %d, want 6", got)
	}
	now = now.Add(3 * time.Minute)
	if got := r.Add("a"); got != 1 {
		t.Fatalf("after a pause: %d", got)
	}
	r.Add("b")
	r.Add("c") // over the cap: one key goes
	if len(r.keys) > 2 {
		t.Fatalf("%d keys", len(r.keys))
	}
}

func TestSwarmBans(t *testing.T) {
	b, _ := NewBans("")
	all, err := b.Add("swarm", "3FA9C1E07B2D", "", 0)
	if err != nil || all.Value != "3fa9c1e07b2d" {
		t.Fatalf("swarm ban: %v, %+v", err, all)
	}
	one, err := b.Add("swarm", "0123456789ab@Shop.Example.COM.", "", 0)
	if err != nil || one.Value != "0123456789ab@shop.example.com" {
		t.Fatalf("swarm ban on a host: %v, %+v", err, one)
	}
	for _, v := range []string{"", "3fa9c1e07b2", "3fa9c1e07b2dd", "3fa9c1e07b2g", "3fa9c1e07b2d@", "3fa9c1e07b2d@bad host"} {
		if _, err := b.Add("swarm", v, "", 0); err == nil {
			t.Errorf("swarm ban %q accepted", v)
		}
	}
	addr := netip.MustParseAddr("203.0.113.1")
	for _, c := range []struct {
		who  Identity
		want *Ban
	}{
		{Identity{Addr: addr, Swarm: "3fa9c1e07b2d", Host: "blog.example.com"}, all},
		{Identity{Addr: addr, Swarm: "0123456789ab", Host: "shop.example.com"}, one},
		{Identity{Addr: addr, Swarm: "0123456789ab", Host: "blog.example.com"}, nil},
		{Identity{Addr: addr, Host: "shop.example.com"}, nil}, // swarms off
	} {
		got := b.Find(c.who)
		if got == nil && c.want != nil || got != nil && (c.want == nil || got.ID != c.want.ID) {
			t.Errorf("Find(%+v) = %v, want %v", c.who, got, c.want)
		}
	}
	b.Match(Identity{Swarm: "3fa9c1e07b2d"})
	b.Find(Identity{Swarm: "3fa9c1e07b2d"})
	for _, ban := range b.List() {
		if want := map[string]uint64{all.ID: 1}[ban.ID]; ban.Hits != want {
			t.Errorf("ban %s: %d hits, want %d (Find counts none)", ban.Value, ban.Hits, want)
		}
	}
}

func TestEarlyRetries(t *testing.T) {
	tr := NewTracker(1000, time.Minute)
	now := time.Unix(1_700_000_000, 0)
	tr.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.1")

	tr.ObserveRequest(ip, "/", 1)
	tr.ObserveResponse(ip, 429, 0, 0, 30*time.Second)
	var s Stats
	for i := 0; i < 5; i++ {
		now = now.Add(time.Second)
		s = tr.ObserveRequest(ip, "/", 1)
	}
	if s.EarlyRetries1m != 5 {
		t.Errorf("early retries within the wait = %d, want 5", s.EarlyRetries1m)
	}
	now = now.Add(30 * time.Second) // the wait is over
	if s = tr.ObserveRequest(ip, "/", 1); s.EarlyRetries1m != 5 {
		t.Errorf("a request after the wait counted: %d", s.EarlyRetries1m)
	}
	tr.ObserveResponse(ip, 503, 0, 0, 48*time.Hour) // capped at an hour
	now = now.Add(MaxRetryAfter + time.Second)
	if s = tr.ObserveRequest(ip, "/", 1); s.EarlyRetries1m != 0 {
		t.Errorf("a request after the cap counted: %d", s.EarlyRetries1m)
	}
}

// A ban keeps the country it was made with, on disk too.
func TestBanCountry(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bans.json")
	b, err := NewBans(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AddFrom("ip", "203.0.113.7", "", "AT", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Add("ja4", "t13d1516h2_aaa_bbb", "", 0); err != nil {
		t.Fatal(err)
	}
	b2, err := NewBans(file)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, ban := range b2.List() {
		got[ban.Value] = ban.Country
	}
	if got["203.0.113.7"] != "AT" || got["t13d1516h2_aaa_bbb"] != "" {
		t.Errorf("countries after a reload: %v", got)
	}
}

// An address with a typo is no fingerprint nobody has: it is refused. A
// proxy's fingerprints of another form are taken.
func TestJA4BanIsAFingerprint(t *testing.T) {
	b, err := NewBans("")
	if err != nil {
		t.Fatal(err)
	}
	for value, ok := range map[string]bool{
		"999.1.1.1": false, "192.0.2.0/33": false, "2001:db8::g": false, "shop.example.com": false, "a b": false, "": false,
		"t13d1516h2_8daaf6152771_02713d6af862": true, "cd08e31494f9531f560d64c695473da9": true,
	} {
		if _, err := b.Add("ja4", value, "", 0); (err == nil) != ok {
			t.Errorf("%q: %v", value, err)
		}
	}
}
