package edgepush

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

var t0 = time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

// ban is one made at t0 for ttl (0: for good). Its id is made of n.
func ban(n int, value, reason string, ttl time.Duration) state.Ban {
	b := state.Ban{ID: fmt.Sprintf("%012x", n), Kind: "ip", Value: value, Reason: reason, Created: t0}
	if strings.Contains(value, "/") {
		b.Kind = "cidr"
	}
	if ttl > 0 {
		b.Expires = t0.Add(ttl)
	}
	return b
}

func rules() Rules {
	return Rules{Sources: state.BanSources, MinTTL: 10 * time.Minute, MaxEntries: 100}
}

// told is a plan in short: "prefix by source" for the entries, "value why"
// for what is held back.
func told(entries []Entry, held []Held) (in, out []string) {
	for _, e := range entries {
		in = append(in, e.Prefix.String()+" "+e.Source)
	}
	for _, h := range held {
		out = append(out, h.Value+" "+h.Why)
	}
	return in, out
}

func wantPlan(t *testing.T, bans []state.Ban, r Rules, in, out []string) []Entry {
	t.Helper()
	entries, held := Plan(bans, r)
	gotIn, gotOut := told(entries, held)
	slices.Sort(gotOut)
	slices.Sort(out)
	if !slices.Equal(gotIn, in) || !slices.Equal(gotOut, out) {
		t.Fatalf("for the list %q, held back %q;\nwant %q and %q", gotIn, gotOut, in, out)
	}
	if len(entries)+len(held) != len(bans) {
		t.Fatalf("%d entries and %d held back of %d bans: one is lost", len(entries), len(held), len(bans))
	}
	return entries
}

func TestPlanGuards(t *testing.T) {
	r := rules()
	r.Protected = []netip.Prefix{netip.MustParsePrefix("9.9.9.0/24"), netip.MustParsePrefix("2606:4700::/32")}
	r.SignedIn = []netip.Prefix{netip.MustParsePrefix("8.8.4.4/32"), netip.MustParsePrefix("2001:4860:1:2::/64")}
	ja4 := state.Ban{ID: "00000000000a", Kind: "ja4", Value: "t13d1516h2_8daaf6152771_b186095e22b6", Created: t0}
	wantPlan(t, []state.Ban{
		ban(1, "8.8.8.8", "scans", time.Hour),
		ban(2, "8.8.4.4", "me", 0),                                  // the dashboard is used from there
		ban(3, "8.8.0.0/16", "and all around me", 0),                // a range that holds it
		ban(4, "9.9.9.9", "a CDN's", time.Hour),                     // protected
		ban(5, "9.9.0.0/16", "a range with a CDN in it", time.Hour), // the same
		ban(6, "192.168.1.7", "at home", time.Hour),
		ban(7, "203.0.113.9", "documentation", time.Hour),
		ban(8, "12.0.0.0/15", "too wide", time.Hour),
		ban(9, "8.8.8.9", "short", 9*time.Minute),
		ja4,
		ban(11, "2001:4860:1:2::5", "IPv6, the /64 the dashboard is used from", time.Hour),
		ban(12, "2001:4860:1:3::/64", "IPv6", time.Hour),
		ban(13, "2606:4700::1111", "protected", time.Hour),
		ban(14, "2001:4860::/31", "too wide", time.Hour),
	}, r,
		[]string{"8.8.8.8/32 manual", "2001:4860:1:3::/64 manual"},
		[]string{"8.8.4.4 signed_in", "8.8.0.0/16 signed_in", "9.9.9.9 protected", "9.9.0.0/16 protected", "192.168.1.7 not_public",
			"203.0.113.9 not_public", "12.0.0.0/15 wide", "8.8.8.9 short", ja4.Value + " no_address", "2001:4860:1:2::5 signed_in",
			"2606:4700::1111 protected", "2001:4860::/31 wide"})
}

// Each family has room of its own, and the one that is full keeps none of the
// other out.
func TestPlanRoom(t *testing.T) {
	r := rules()
	r.Room = 2
	entries, held := Plan([]state.Ban{ban(1, "8.8.8.1", "", 0), ban(2, "8.8.8.2", "", 0), ban(3, "8.8.8.3", "", 0), ban(4, "2620:fe::1", "", 0), ban(5, "2620:fe::2", "", 0), ban(6, "2620:fe::3", "", 0)}, r)
	if len(entries) != 4 || len(held) != 2 || held[0].Why != WhyFull || held[1].Why != WhyFull || held[0].Value == held[1].Value {
		t.Fatalf("%+v %+v", entries, held)
	}
}

// With no list for IPv6 addresses their bans stay here, each for what else
// holds it back first.
func TestPlanNoIPv6(t *testing.T) {
	r := rules()
	r.NoIPv6, r.Unproven = true, []string{"cloudfront"}
	wantPlan(t, []state.Ban{
		ban(1, "8.8.8.8", "scans", time.Hour),
		ban(2, "2001:4860:1:3::/64", "scans", time.Hour),
		ban(3, "2001:4860:1:4::1", state.OffenderReason+"ban 3 in a row", time.Hour),
		ban(4, "2001:4860:1:5::1", "short", time.Minute),
	}, r, []string{"8.8.8.8/32 manual"}, []string{"2001:4860:1:3::/64 no_ipv6", "2001:4860:1:4::1 no_ipv6", "2001:4860:1:5::1 short"})
}

// What tells who made a ban is its reason; a source left out stays here.
func TestPlanSources(t *testing.T) {
	bans := []state.Ban{
		ban(1, "8.8.8.1", state.CanaryReason+"followed the notice", time.Hour),
		ban(2, "8.8.8.2", state.OffenderReason+"ban 3 in a row", time.Hour),
		ban(3, "8.8.8.3", state.MCPReason+"scans", time.Hour),
		ban(4, "8.8.8.4", "scans", time.Hour),
	}
	wantPlan(t, bans, rules(), []string{"8.8.8.4/32 manual", "8.8.8.3/32 mcp", "8.8.8.1/32 canary", "8.8.8.2/32 offender"}, nil)
	r := rules()
	r.Sources = []string{state.FromPerson}
	wantPlan(t, bans, r, []string{"8.8.8.4/32 manual"}, []string{"8.8.8.1 source", "8.8.8.2 source", "8.8.8.3 source"})
}

// While someone else may name the client of a request, only what a person
// decided on goes to the list, and of the other bans later only those made
// after that was over: the ones before may be of someone who sent nothing.
func TestPlanUnproven(t *testing.T) {
	bans := []state.Ban{
		ban(1, "8.8.8.1", state.CanaryReason+"followed the notice", time.Hour),
		ban(2, "8.8.8.2", state.OffenderReason+"ban 3 in a row", time.Hour),
		ban(3, "8.8.8.3", state.MCPReason+"scans", time.Hour),
		ban(4, "8.8.8.4", "scans", time.Hour),
		ban(5, "8.8.8.5", state.OffenderReason+"short", time.Minute),
		ban(6, "9.9.9.9", state.OffenderReason+"protected", time.Hour),
	}
	all := []string{"8.8.8.4/32 manual", "8.8.8.3/32 mcp", "8.8.8.1/32 canary", "8.8.8.2/32 offender"}
	person := []string{"8.8.8.4/32 manual"}
	other := []string{"8.8.8.5 short", "9.9.9.9 protected"} // proven, they would stay here all the same
	unproven := append([]string{"8.8.8.1 unproven", "8.8.8.2 unproven", "8.8.8.3 unproven"}, other...)
	for name, c := range map[string]struct {
		unproven []string
		proven   time.Time
		in, out  []string
	}{
		"no CDN names clients":     {nil, time.Time{}, all, other},
		"one may":                  {[]string{"cloudflare"}, time.Time{}, person, unproven},
		"one may, another did not": {[]string{"fastly"}, t0.Add(-time.Hour), person, unproven},
		"proven before":            {nil, t0.Add(-provenAfter), all, other},
		"proven just before":       {nil, t0.Add(-provenAfter + time.Second), person, unproven}, // another worker may not have known yet
		"proven after":             {nil, t0.Add(time.Second), person, unproven},
	} {
		t.Run(name, func(t *testing.T) {
			r := rules()
			r.Protected = []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")}
			r.Unproven, r.Proven = c.unproven, c.proven
			wantPlan(t, bans, r, slices.Clone(c.in), slices.Clone(c.out))
		})
	}
	// Held back, a ban takes no place and covers no other one: a person's
	// goes to the list though a longer one of tempeh's own holds it.
	r := rules()
	r.Unproven, r.MaxEntries = []string{"cloudflare"}, 1
	wantPlan(t, []state.Ban{ban(1, "8.8.8.0/24", state.OffenderReason, 0), ban(2, "8.8.8.8", state.OffenderReason, 0), ban(3, "8.8.8.8", "", time.Hour)}, r,
		[]string{"8.8.8.8/32 manual"}, []string{"8.8.8.0/24 unproven", "8.8.8.8 unproven"})
}

// By how long a ban was made for, not what is left of it: one on the list
// is not taken off it early.
func TestPlanShort(t *testing.T) {
	b := ban(1, "8.8.8.8", "", 10*time.Minute)
	wantPlan(t, []state.Ban{b}, rules(), []string{"8.8.8.8/32 manual"}, nil)
}

// One address banned twice is one entry, until the later end, and in the
// place of whoever counts first.
func TestPlanSameAddress(t *testing.T) {
	r := rules()
	bans := []state.Ban{
		ban(1, "8.8.8.8", "a person's", time.Hour),
		ban(2, "8.8.8.8/32", state.OffenderReason+"x", 48*time.Hour),
		ban(3, "9.9.9.9", state.MCPReason+"x", 0),
	}
	for range 2 {
		es := wantPlan(t, bans, r, []string{"8.8.8.8/32 offender", "9.9.9.9/32 mcp"}, []string{"8.8.8.8 covered"})
		if !es[0].Until.Equal(t0.Add(48 * time.Hour)) {
			t.Fatalf("until %v, not the later end", es[0].Until)
		}
		slices.Reverse(bans)
	}
	// Of two that end together the person's counts, whatever else there is
	// and in whatever order.
	three := []state.Ban{ban(1, "8.8.8.8", state.MCPReason+"x", 0), ban(2, "8.8.8.8", "", time.Hour), ban(3, "8.8.8.8", "", 0)}
	for _, o := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		es, _ := Plan([]state.Ban{three[o[0]], three[o[1]], three[o[2]]}, r)
		if len(es) != 1 || es[0].Ban != three[2].ID || es[0].Source != state.FromPerson {
			t.Fatalf("%v: %+v", o, es)
		}
	}
	// Full: the person's place, not the offender's.
	r.MaxEntries = 1
	wantPlan(t, bans, r, []string{"8.8.8.8/32 offender"}, []string{"8.8.8.8 covered", "9.9.9.9 full"})
}

// An address in a banned range needs no entry of its own, unless its ban
// lasts longer or the range comes after it.
// One machine with a /48 to itself gets no more of the list than a few places,
// whatever it does to be banned; a person's bans there all count.
func TestPlanCrowded(t *testing.T) {
	own := state.OffenderReason + ": x"
	var bans []state.Ban
	for i := range 40 {
		bans = append(bans, ban(i, fmt.Sprintf("2a01:4f8:abcd:%x::/64", i), own, time.Hour))
	}
	bans = append(bans, ban(50, "2a01:4f8:abce:1::/64", own, time.Hour), ban(51, "8.8.8.8", own, time.Hour), ban(52, "8.8.8.9", own, time.Hour))
	for i := range 10 {
		bans = append(bans, ban(60+i, fmt.Sprintf("2a01:4f8:abcd:ff%02x::/64", i), "by hand", time.Hour))
	}
	r := rules()
	r.Listed = map[netip.Prefix]bool{netip.MustParsePrefix("2a01:4f8:abcd:20::/64"): true}
	entries, held := Plan(bans, r)
	n := map[string]int{}
	for _, e := range entries {
		p, _ := e.Prefix.Addr().Prefix(48)
		if !p.Addr().Is4() {
			n[p.String()+" "+e.Source]++
		}
	}
	if len(entries) != 8+1+2+10 || n["2a01:4f8:abcd::/48 offender"] != 8 || n["2a01:4f8:abcd::/48 manual"] != 10 || len(held) != 32 || held[0].Why != WhyCrowded || held[31].Why != WhyCrowded {
		t.Fatalf("%v, %d held back", n, len(held))
	}
	if !slices.ContainsFunc(entries, func(e Entry) bool { return e.Prefix.String() == "2a01:4f8:abcd:20::/64" }) {
		t.Fatal("the one on the list already makes room for another")
	}
	// A wider ban in effect stands for all of them.
	wide := append(bans, ban(90, "2a01:4f8::/32", own, 0))
	if entries, _ := Plan(wide, rules()); len(entries) != 1+2+10 {
		t.Fatalf("%d entries", len(entries))
	}
}

func TestPlanCovered(t *testing.T) {
	r := rules()
	wantPlan(t, []state.Ban{
		ban(1, "8.8.8.8", "", time.Hour),
		ban(2, "8.8.8.0/24", "", 2*time.Hour),
		ban(3, "8.8.0.0/20", "", 3*time.Hour),
	}, r, []string{"8.8.0.0/20 manual"}, []string{"8.8.8.8 covered", "8.8.8.0/24 covered"})
	wantPlan(t, []state.Ban{
		ban(1, "8.8.8.8", "for good", 0),
		ban(2, "8.8.8.0/24", "", 2*time.Hour),
	}, r, []string{"8.8.8.8/32 manual", "8.8.8.0/24 manual"}, nil)
	// The range is tempeh's own, the address a person's: with room for one,
	// the person's is on the list, so it must not count as covered.
	bans := []state.Ban{ban(1, "8.8.8.8", "", time.Hour), ban(2, "8.8.8.0/24", state.OffenderReason+"x", 2*time.Hour)}
	r.MaxEntries = 1
	wantPlan(t, bans, r, []string{"8.8.8.8/32 manual"}, []string{"8.8.8.0/24 full"})
}

// With no room for all, what is on the list stays before a new ban that is as
// good: each would push another out else, change after change. A person's ban
// comes first all the same.
func TestPlanListed(t *testing.T) {
	r := rules()
	r.MaxEntries = 1
	bans := []state.Ban{ban(1, "8.8.8.8", state.OffenderReason+"x", time.Hour), ban(2, "8.8.4.4", state.OffenderReason+"x", 3*time.Hour)}
	wantPlan(t, bans, r, []string{"8.8.4.4/32 offender"}, []string{"8.8.8.8 full"})
	r.Listed = map[netip.Prefix]bool{netip.MustParsePrefix("8.8.8.8/32"): true}
	wantPlan(t, bans, r, []string{"8.8.8.8/32 offender"}, []string{"8.8.4.4 full"})
	wantPlan(t, append(bans, ban(3, "1.0.0.1", "", time.Hour)), r, []string{"1.0.0.1/32 manual"}, []string{"8.8.8.8 full", "8.8.4.4 full"})
	// A wider ban takes the place of one on the list only with a place of its own.
	wide := []state.Ban{ban(1, "8.8.8.8", state.OffenderReason+"x", time.Hour), ban(2, "8.8.8.0/24", state.OffenderReason+"x", 3*time.Hour)}
	wantPlan(t, wide, r, []string{"8.8.8.8/32 offender"}, []string{"8.8.8.0/24 full"})
	r.MaxEntries = 2
	wantPlan(t, wide, r, []string{"8.8.8.8/32 offender", "8.8.8.0/24 offender"}, nil)
	r.Listed[netip.MustParsePrefix("8.8.8.0/24")] = true
	wantPlan(t, wide, r, []string{"8.8.8.0/24 offender"}, []string{"8.8.8.8 covered"})
}

// Whatever the bans, no entry touches what is protected, there are never
// more than allowed, and each address of a ban for the list is on it for as
// long as the ban, unless it is full.
func TestPlanHolds(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		r := rules()
		r.MaxEntries = 1 + rnd.IntN(60)
		for range 4 {
			r.Protected = append(r.Protected, randPrefix(rnd))
		}
		r.SignedIn = []netip.Prefix{randPrefix(rnd)}
		var bans []state.Ban
		for i := range 40 {
			reason := []string{"", state.MCPReason, state.OffenderReason, state.CanaryReason}[rnd.IntN(4)]
			bans = append(bans, ban(i, randPrefix(rnd).String(), reason, time.Duration(rnd.IntN(5))*time.Hour))
		}
		entries, held := Plan(bans, r)
		if len(entries) > r.MaxEntries || len(entries)+len(held) != len(bans) {
			t.Fatalf("%d entries (at most %d), %d held back of %d bans", len(entries), r.MaxEntries, len(held), len(bans))
		}
		for _, e := range entries {
			for _, p := range append(slices.Clone(r.Protected), r.SignedIn...) {
				if p.Overlaps(e.Prefix) {
					t.Fatalf("%s is for the list and touches %s", e.Prefix, p)
				}
			}
		}
		byID := map[string]state.Ban{}
		for _, b := range bans {
			byID[b.ID] = b
		}
		full := slices.ContainsFunc(held, func(h Held) bool { return h.Why == WhyFull })
		for _, h := range held {
			if h.Why != WhyCovered || full {
				continue
			}
			b := byID[h.Ban]
			p, _ := b.Prefix()
			if !slices.ContainsFunc(entries, func(e Entry) bool {
				return e.Prefix.Bits() <= p.Bits() && e.Prefix.Contains(p.Addr()) && later(e.Until, b.Expires) >= 0
			}) {
				t.Fatalf("%s is held back as covered, and no entry holds it for as long: %v", p, entries)
			}
		}
	}
}

// randPrefix is a small network in 8.8.0.0/20.
func randPrefix(rnd *rand.Rand) netip.Prefix {
	a := netip.AddrFrom4([4]byte{8, 8, byte(rnd.IntN(16)), byte(rnd.IntN(256))})
	return netip.PrefixFrom(a, 20+rnd.IntN(13)).Masked()
}

func TestRanges(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 4))
	for range 200 {
		var list []netip.Prefix
		for range rnd.IntN(12) {
			list = append(list, randPrefix(rnd))
		}
		list = append(list, netip.MustParsePrefix("2001:4860::/48"), netip.MustParsePrefix("::ffff:1.1.1.0/120"), netip.Prefix{})
		r := newRanges(list)
		for range 50 {
			p := randPrefix(rnd)
			want := slices.ContainsFunc(list, func(q netip.Prefix) bool { return q.IsValid() && q.Overlaps(p) })
			if r.overlap(p) != want {
				t.Fatalf("overlap of %s with %v: %v, want %v", p, list, !want, want)
			}
		}
		for s, want := range map[string]bool{"2001:4860:0:1::/64": true, "2001:4860:1::/64": false, "2001::/16": true, "1.1.1.1/32": true, "1.1.2.0/24": false, "0.0.0.0/0": true} {
			if r.overlap(netip.MustParsePrefix(s)) != want {
				t.Fatalf("overlap of %s: %v", s, !want)
			}
		}
	}
	if newRanges(nil).overlap(netip.MustParsePrefix("8.8.8.8/32")) {
		t.Fatal("no ranges overlap nothing")
	}
}

func BenchmarkPlan(b *testing.B) {
	r := rules()
	r.MaxEntries = state.MaxBans
	for i := range 2000 {
		r.Protected = append(r.Protected, netip.PrefixFrom(netip.AddrFrom4([4]byte{104, byte(i >> 8), byte(i), 0}), 24))
	}
	bans := make([]state.Ban, state.MaxBans)
	for i := range bans {
		bans[i] = ban(i, netip.AddrFrom4([4]byte{8, byte(i >> 16), byte(i >> 8), byte(i)}).String(), "", time.Hour)
	}
	for b.Loop() {
		Plan(bans, r)
	}
}
