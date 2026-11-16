package state

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

// The index answers like going through every ban: the narrowest address
// ban first, then ja4, then swarm; expired bans never; mapped IPv4 as
// IPv4, in an address and in a network; a removed ban at once.
func TestBanIndex(t *testing.T) {
	b, _ := NewBans(filepath.Join(t.TempDir(), "bans.json"))
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	b.now = func() time.Time { return now }
	add := func(kind, value string, ttl time.Duration) *Ban {
		t.Helper()
		ban, err := b.Add(kind, value, kind+" "+value, ttl)
		if err != nil {
			t.Fatal(err)
		}
		return ban
	}
	net24 := add("cidr", "198.51.100.0/24", 0)
	one := add("ip", "198.51.100.9", 0)
	mapped := add("ip", "::ffff:192.0.2.1", 0)
	mappedNet := add("cidr", "::ffff:192.0.2.128/121", 0)
	if _, err := b.Add("cidr", "::ffff:0.0.0.0/90", "", 0); err == nil {
		t.Error("an IPv4-mapped network shorter than /96 was taken")
	}
	net48 := add("cidr", "2001:db8:1::/48", 0)
	net64 := add("cidr", "2001:db8:1:2::/64", 0)
	gone := add("ip", "203.0.113.5", time.Minute)
	ja4 := add("ja4", "t13d1516h2_aaa_bbb", 0)
	swarmHost := add("swarm", "0123456789ab@shop.example.com", 0)

	for _, c := range []struct {
		who  Identity
		want *Ban
	}{
		{Identity{Addr: netip.MustParseAddr("198.51.100.9")}, one},
		{Identity{Addr: netip.MustParseAddr("198.51.100.10")}, net24},
		{Identity{Addr: netip.MustParseAddr("::ffff:198.51.100.9")}, one},
		{Identity{Addr: netip.MustParseAddr("192.0.2.1")}, mapped},
		{Identity{Addr: netip.MustParseAddr("192.0.2.200")}, mappedNet},
		{Identity{Addr: netip.MustParseAddr("::ffff:192.0.2.200")}, mappedNet},
		{Identity{Addr: netip.MustParseAddr("192.0.2.100")}, nil},
		{Identity{Addr: netip.MustParseAddr("2001:db8:1:2::7")}, net64},
		{Identity{Addr: netip.MustParseAddr("2001:db8:1:3::7")}, net48},
		{Identity{Addr: netip.MustParseAddr("2001:db8:2::7")}, nil},
		{Identity{Addr: netip.MustParseAddr("198.51.100.9"), JA4: "t13d1516h2_aaa_bbb"}, one},
		{Identity{Addr: netip.MustParseAddr("203.0.113.1"), JA4: "t13d1516h2_aaa_bbb"}, ja4},
		{Identity{Swarm: "0123456789ab", Host: "shop.example.com"}, swarmHost},
		{Identity{Swarm: "0123456789ab", Host: "www.example.com"}, nil},
		{Identity{}, nil},
	} {
		if got := b.Find(c.who); idOf(got) != idOf(c.want) {
			t.Errorf("Find(%+v) = %v, want %v", c.who, banID(got), banID(c.want))
		}
	}
	if idOf(b.Find(Identity{Addr: netip.MustParseAddr("203.0.113.5")})) != gone.ID {
		t.Fatal("a ban in effect did not match")
	}
	now = now.Add(2 * time.Minute)
	if b.Find(Identity{Addr: netip.MustParseAddr("203.0.113.5")}) != nil {
		t.Error("an expired ban matched")
	}
	if ok, _ := b.Remove(one.ID); !ok || idOf(b.Find(Identity{Addr: netip.MustParseAddr("198.51.100.9")})) != net24.ID {
		t.Error("a removed ban still answers")
	}

	// Another worker (or a restart) reads the file: indexed as well.
	again, _ := NewBans(b.file)
	again.now = b.now
	if again.Find(Identity{Addr: netip.MustParseAddr("2001:db8:1:2::7")}) == nil {
		t.Error("bans read from the file are not indexed")
	}
}

func idOf(b *Ban) string {
	if b == nil {
		return ""
	}
	return b.ID
}

func banID(b *Ban) string {
	if b == nil {
		return "none"
	}
	return b.ID + " (" + b.Kind + " " + b.Value + ")"
}

// Many random bans and addresses: the index finds a ban exactly when going
// through all of them does, and one that covers the address.
func TestBanIndexAgrees(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	b, _ := NewBans("")
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	b.now = func() time.Time { return now }
	addr := func() netip.Addr {
		if r.IntN(2) == 0 {
			return netip.AddrFrom4([4]byte{198, 51, byte(r.IntN(4)), byte(r.IntN(256))})
		}
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, byte(r.IntN(4)), 0, byte(r.IntN(4)), 15: byte(r.IntN(256))})
	}
	err := b.update(func(m map[string]*Ban) bool {
		for i := range 2000 {
			a := addr()
			bits := []int{8, 16, 24, 30, 32}[r.IntN(5)]
			if a.Is6() {
				bits = []int{32, 48, 56, 64, 120, 128}[r.IntN(6)]
			}
			p, _ := a.Prefix(bits)
			ban := &Ban{ID: fmt.Sprintf("%06x", i), Kind: "cidr", Value: p.String(), Created: now.Add(-time.Duration(i) * time.Second)}
			if r.IntN(3) == 0 {
				ban.Expires = now.Add(time.Duration(r.IntN(120)-60) * time.Second)
			}
			if err := ban.init(); err != nil {
				t.Fatal(err)
			}
			m[ban.ID] = ban
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 20000 {
		a := addr()
		covered := false
		for _, ban := range b.byID {
			if !ban.expired(now) && ban.prefix.Contains(a) {
				covered = true
				break
			}
		}
		got := b.Find(Identity{Addr: a})
		if (got != nil) != covered || got != nil && (got.expired(now) || !got.prefix.Contains(a)) {
			t.Fatalf("%s: found %v, covered %v", a, banID(got), covered)
		}
	}
}

// No more than MaxBans: the expired make room first, then a ban is refused.
// Prune takes the expired out of the file.
func TestBansBounded(t *testing.T) {
	b, _ := NewBans(filepath.Join(t.TempDir(), "bans.json"))
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	b.now = func() time.Time { return now }
	fill := func(expires time.Time) {
		t.Helper()
		err := b.update(func(m map[string]*Ban) bool {
			for i := len(m); i < MaxBans; i++ {
				ban := &Ban{ID: fmt.Sprintf("f%06d", i), Kind: "ip", Value: netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String(),
					Reason: OffenderReason + "test", Created: now, Expires: expires}
				_ = ban.init()
				m[ban.ID] = ban
			}
			return true
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	fill(time.Time{})
	if _, err := b.Add("ip", "203.0.113.1", "", 0); err != ErrTooManyBans {
		t.Fatalf("past MaxBans: %v", err)
	}
	if n := b.CountActive(OffenderReason); n != MaxBans {
		t.Fatalf("counted %d", n)
	}

	b2, _ := NewBans(filepath.Join(t.TempDir(), "bans.json"))
	b2.now = b.now
	b = b2
	fill(now.Add(time.Minute))
	now = now.Add(2 * time.Minute)
	if _, err := b.Add("ip", "203.0.113.1", "", 0); err != nil {
		t.Fatalf("the expired made no room: %v", err)
	}
	if n := b.CountActive(""); n != 1 {
		t.Fatalf("in effect after the expired went: %d", n)
	}

	// Prune: expired bans leave the file without anyone listing them.
	if _, err := b.Add("ip", "203.0.113.2", "", time.Minute); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if err := b.Prune(); err != nil {
		t.Fatal(err)
	}
	again, _ := NewBans(b.file)
	if len(again.byID) != 1 {
		t.Fatalf("the file holds %d bans after Prune", len(again.byID))
	}
}

// What a request pays to be looked up among the most bans there can be.
func BenchmarkBansFind(b *testing.B) {
	bans, _ := NewBans("")
	_ = bans.update(func(m map[string]*Ban) bool {
		for i := range MaxBans {
			ban := &Ban{ID: fmt.Sprintf("%06d", i), Kind: "cidr", Created: time.Now()}
			if i%2 == 0 {
				ban.Value = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32).String()
			} else {
				ban.Value = netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i >> 16), byte(i >> 8), byte(i)}), 64).String()
			}
			_ = ban.init()
			m[ban.ID] = ban
		}
		return true
	})
	who := Identity{Addr: netip.MustParseAddr("2001:db8:ffff::1"), JA4: "t13d1516h2_aaa_bbb", Swarm: "0123456789ab", Host: "shop.example.com"}
	b.ResetTimer()
	for range b.N {
		bans.Find(who)
	}
}
