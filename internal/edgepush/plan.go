// Package edgepush hands tempeh's bans on to a CDN, so it refuses the banned
// clients at its edge, before they reach tempeh's line (edge_push). Plan
// says which bans that takes in and which are held back, and why; Client
// reads and changes the list at the CDN; Pusher keeps an eye on both.
//
// What reaches the CDN refuses people tempeh never sees, so tempeh cannot
// let them back in by itself: everything here errs on the side of leaving
// a ban out. Held back, it still holds in tempeh.
package edgepush

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/0x3e4/tempeh/internal/netguard"
	"github.com/0x3e4/tempeh/internal/state"
)

// The widest network handed on, as an MCP client's proposal may ban and
// the kernel blocklist takes.
const widestV4, widestV6 = 16, 32

// Rules say which bans are handed on.
type Rules struct {
	Sources    []string       // whose bans (state.BanSources)
	MinTTL     time.Duration  // bans made for less stay here
	MaxEntries int            // at most so many
	Protected  []netip.Prefix // a ban that touches one of these stays here
	SignedIn   []netip.Prefix // where people signed in to the dashboard come from
	// Unproven are the CDNs whose every customer may name the client of a
	// request just now, and Proven is since when there are none. The bans of
	// such requests are of whoever was named: until then only those a person
	// made are handed on.
	Unproven []string
	Proven   time.Time
	// Room is how many IPv4 addresses the list takes, and as many IPv6 ones;
	// 0: MaxEntries alone counts.
	Room int
	// NoIPv6: the list takes no IPv6 addresses. AWS keeps them in a set of
	// their own, and none is named.
	NoIPv6 bool
	// Listed is what the CDN's list holds already, as last read: with no
	// room for all, a new ban does not push out one that is as good.
	Listed map[netip.Prefix]bool
}

// Entry is a ban as the CDN's list is to hold it.
type Entry struct {
	Prefix netip.Prefix `json:"prefix"`
	Ban    string       `json:"ban"` // its id
	Source string       `json:"source"`
	Until  time.Time    `json:"until,omitzero"` // zero: for good
	// OnList is whether the CDN's list holds it, as it was last read and
	// changed since; nil: that is not known, or the list is not kept. Report
	// sets it.
	OnList *bool `json:"on_list,omitempty"`

	rank   int  // the best rank of the bans of these addresses
	listed bool // Rules.Listed
}

// Held is a ban held back, and why (one of Whys).
type Held struct {
	Ban   string `json:"ban"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Why   string `json:"why"`
}

// Why a ban is held back.
const (
	WhyNoAddress = "no_address" // a fingerprint's or a swarm's: a CDN's list holds addresses
	WhySource    = "source"     // edge_push.sources leaves out who made it
	WhyShort     = "short"      // made for less than edge_push.min_ttl
	WhyWide      = "wide"       // wider than an IPv4 /16 or an IPv6 /32
	WhyNotPublic = "not_public" // not on the internet in every address
	WhyProtected = "protected"  // touches what must never be refused (Rules.Protected)
	WhySignedIn  = "signed_in"  // someone signed in to the dashboard from there
	WhyNoIPv6    = "no_ipv6"    // of IPv6 addresses, for which no list is named (Rules.NoIPv6)
	WhyUnproven  = "unproven"   // no person made it, and someone else may have named its client (Rules.Unproven)
	WhyCovered   = "covered"    // another ban, which comes first, holds the same addresses for as long
	WhyCrowded   = "crowded"    // beyond maxNear bans of tempeh's own in one IPv6 /48
	WhyFull      = "full"       // beyond edge_push.max_entries
)

// Whys are the reasons above, for what counts by them.
var Whys = []string{WhyNoAddress, WhySource, WhyShort, WhyWide, WhyNotPublic, WhyProtected, WhySignedIn, WhyNoIPv6, WhyUnproven, WhyCovered, WhyCrowded, WhyFull}

// maxNear is how many bans tempeh made by itself in one IPv6 /48 go to the
// list. One machine can have as many addresses as it likes there and get each
// banned: they would take the room, and the hour's changes, from all others.
const maxNear = 8

// provenAfter is how long a ban still counts as made without the proof: the
// workers learn of it from each other, and their clocks differ a little.
const provenAfter = time.Minute

// unproven reports whether the client of ban may have been named by someone
// else. What a person banned they looked at, a proposal they confirmed too.
func (r *Rules) unproven(ban *state.Ban, source string) bool {
	return source != state.FromPerson && (len(r.Unproven) > 0 || ban.Created.Before(r.Proven.Add(provenAfter)))
}

// Plan is what the CDN's list is to hold of the bans in effect, those that
// count first when there is no room for all first, and what is held back.
func Plan(bans []state.Ban, r Rules) ([]Entry, []Held) {
	protected, signedIn := newRanges(r.Protected), newRanges(r.SignedIn)
	held := []Held{}
	hold := func(ban *state.Ban, why string) {
		held = append(held, Held{Ban: ban.ID, Kind: ban.Kind, Value: ban.Value, Why: why})
	}
	taken := make(map[string]*state.Ban, len(bans)) // by id
	drop := func(e Entry, why string) { hold(taken[e.Ban], why) }

	one := make(map[netip.Prefix]Entry, len(bans)) // a list holds an address once
	for i := range bans {
		ban := &bans[i]
		p, ok := ban.Prefix()
		source := ban.Source()
		switch {
		case !ok:
			hold(ban, WhyNoAddress)
		case !slices.Contains(r.Sources, source):
			hold(ban, WhySource)
		// By how long it was made for, not what is left of it: a ban on the
		// list stays there until it ends.
		case !ban.Expires.IsZero() && ban.Expires.Sub(ban.Created) < r.MinTTL:
			hold(ban, WhyShort)
		case p.Bits() < widest(p):
			hold(ban, WhyWide)
		case netguard.PublicPrefix(p) != "":
			hold(ban, WhyNotPublic)
		case protected.overlap(p):
			hold(ban, WhyProtected)
		case signedIn.overlap(p):
			hold(ban, WhySignedIn)
		case r.NoIPv6 && !p.Addr().Is4():
			hold(ban, WhyNoIPv6)
		case r.unproven(ban, source): // the last: what else holds it back does so when it is proven, too
			hold(ban, WhyUnproven)
		default:
			taken[ban.ID] = ban
			e := Entry{Prefix: p, Ban: ban.ID, Source: source, Until: ban.Expires, rank: rank(source), listed: r.Listed[p]}
			if was, twice := one[p]; twice {
				// The one that lasts longest stands for all of them, in the
				// best place of any.
				best := min(was.rank, e.rank)
				if cmp.Or(later(e.Until, was.Until), cmp.Compare(rank(was.Source), rank(e.Source)), cmp.Compare(was.Ban, e.Ban)) < 0 {
					was, e = e, was
				}
				drop(was, WhyCovered)
				e.rank = best
			}
			one[p] = e
		}
	}

	entries := []Entry{}
	near, of := map[netip.Prefix]int{}, map[bool]int{} // of: by whether it is IPv4
	for _, e := range slices.SortedFunc(maps.Values(one), first) {
		var network netip.Prefix // to count by, if to be counted
		if e.rank == rankOwn && !e.Prefix.Addr().Is4() && e.Prefix.Bits() >= 48 {
			network, _ = e.Prefix.Addr().Prefix(48)
		}
		switch {
		case covered(e, one):
			drop(e, WhyCovered)
		case network.IsValid() && near[network] >= maxNear:
			drop(e, WhyCrowded)
		case len(entries) >= r.MaxEntries, r.Room > 0 && of[e.Prefix.Addr().Is4()] >= r.Room:
			drop(e, WhyFull)
		default:
			near[network]++
			of[e.Prefix.Addr().Is4()]++
			entries = append(entries, e)
		}
	}
	slices.SortFunc(held, func(a, b Held) int { return cmp.Or(cmp.Compare(a.Why, b.Why), cmp.Compare(a.Ban, b.Ban)) })
	return entries, held
}

// first orders the entries by which counts first when there is no room for
// all: those a person decided on, then those on the list already, then
// those that last longer, then the wider.
func first(a, b Entry) int {
	return cmp.Or(
		cmp.Compare(a.rank, b.rank),
		boolFirst(a.listed, b.listed),
		later(b.Until, a.Until),
		cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()),
		a.Prefix.Addr().Compare(b.Prefix.Addr()))
}

func boolFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// rankOwn is the place of tempeh's own bans.
const rankOwn = 2

// rank is a source's place: a person's bans, an MCP client's, tempeh's own.
func rank(source string) int {
	switch source {
	case state.FromPerson:
		return 0
	case state.FromMCP:
		return 1
	}
	return rankOwn
}

// later compares two ends, the zero time being never: 1 when a is the
// later one.
func later(a, b time.Time) int {
	switch {
	case a.IsZero() && b.IsZero():
		return 0
	case a.IsZero():
		return 1
	case b.IsZero():
		return -1
	}
	return a.Compare(b)
}

// covered reports whether a wider entry of all holds the addresses of e, for
// as long and counting first: then e says nothing more, and takes a place.
// The wider one comes before e when there is no room for all, so it is
// never left out while e would have had a place; and one on the list stays
// until the wider one is there too.
func covered(e Entry, all map[netip.Prefix]Entry) bool {
	for bits := e.Prefix.Bits() - 1; bits >= widest(e.Prefix); bits-- {
		p, err := e.Prefix.Addr().Prefix(bits)
		if err != nil {
			return false
		}
		if w, ok := all[p]; ok && first(w, e) < 0 && later(w.Until, e.Until) >= 0 {
			return true
		}
	}
	return false
}

// widest is the fewest bits a network of p's family may have.
func widest(p netip.Prefix) int {
	if p.Addr().Is4() {
		return widestV4
	}
	return widestV6
}
