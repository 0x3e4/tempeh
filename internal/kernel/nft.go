// Package kernel applies tempeh's blocklist in the Linux kernel with
// nftables, so blocked clients are dropped before the TCP handshake, TLS
// handshake or any HTTP parsing costs CPU.
//
// Everything lives in one table owned by tempeh (default "inet tempeh"):
// two interval sets with per-element timeouts and a prerouting chain at
// priority -300, ahead of connection tracking and Docker's port mapping.
// Only the configured ports are affected, TCP and UDP (HTTP/3 runs over
// QUIC on UDP), so SSH and other services stay reachable. Every element has a timeout: if tempeh or the enforcer
// stops, blocks expire on their own.
package kernel

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Entry is one range to drop and when the block ends (zero: until removed).
type Entry struct {
	Prefix  netip.Prefix
	Expires time.Time
}

// Options control what the enforcer is allowed to block.
type Options struct {
	Table      string
	Ports      []uint16 // TCP destination ports to protect
	AllPorts   bool     // drop all traffic from blocked ranges (careful: includes SSH)
	NeverBlock []netip.Prefix
	MinBitsV4  int // broadest IPv4 prefix accepted (e.g. 16 refuses a /8)
	MinBitsV6  int
	MaxEntries int
	MaxTTL     time.Duration // longest timeout given to any element
}

// DefaultNeverBlock is always protected, whatever else is configured.
var DefaultNeverBlock = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("0.0.0.0/8"),
}

// Validate checks the options and fills defaults.
func (o *Options) Validate() error {
	if o.Table == "" {
		o.Table = "tempeh"
	}
	for _, r := range o.Table {
		if !(r == '_' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return fmt.Errorf("invalid table name %q", o.Table)
		}
	}
	if len(o.Ports) == 0 && !o.AllPorts {
		return fmt.Errorf("no ports: pass the ports tempeh listens on (e.g. 80,443), or \"all\"")
	}
	for _, p := range o.Ports {
		if p == 0 {
			return fmt.Errorf("invalid port 0")
		}
	}
	if o.MinBitsV4 == 0 {
		o.MinBitsV4 = 16
	}
	if o.MinBitsV6 == 0 {
		o.MinBitsV6 = 32
	}
	if o.MaxEntries == 0 {
		o.MaxEntries = 100_000
	}
	if o.MaxTTL <= 0 {
		o.MaxTTL = time.Hour
	}
	o.NeverBlock = append(append([]netip.Prefix(nil), DefaultNeverBlock...), o.NeverBlock...)
	return nil
}

type element struct {
	prefix  netip.Prefix
	timeout time.Duration
}

// Plan turns entries into set elements: drops expired, protected, too broad
// and contained ranges (interval sets reject overlaps), caps the count and
// the timeouts. skipped explains every entry that was refused.
func (o *Options) Plan(entries []Entry, now time.Time) (v4, v6 []element, skipped []string) {
	type cand struct {
		p   netip.Prefix
		exp time.Time
	}
	var cands []cand
	for _, e := range entries {
		p := e.Prefix.Masked()
		if !p.IsValid() {
			continue
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		if !e.Expires.IsZero() && !e.Expires.After(now) {
			continue
		}
		minBits := o.MinBitsV6
		if p.Addr().Is4() {
			minBits = o.MinBitsV4
		}
		if p.Bits() < minBits {
			skipped = append(skipped, fmt.Sprintf("%s: broader than /%d", p, minBits))
			continue
		}
		if prot := o.protected(p); prot.IsValid() {
			skipped = append(skipped, fmt.Sprintf("%s: overlaps protected %s", p, prot))
			continue
		}
		cands = append(cands, cand{p, e.Expires})
	}

	// Sort by address, broader first, so a container precedes what it contains.
	sort.Slice(cands, func(i, j int) bool {
		if c := cands[i].p.Addr().Compare(cands[j].p.Addr()); c != 0 {
			return c < 0
		}
		return cands[i].p.Bits() < cands[j].p.Bits()
	})
	var cur netip.Prefix
	for _, c := range cands {
		if cur.IsValid() && cur.Bits() <= c.p.Bits() && cur.Contains(c.p.Addr()) {
			continue // already covered
		}
		cur = c.p
		ttl := o.MaxTTL
		if !c.exp.IsZero() {
			ttl = min(c.exp.Sub(now), o.MaxTTL)
		}
		el := element{c.p, max(ttl.Truncate(time.Second), time.Second)}
		if len(v4)+len(v6) >= o.MaxEntries {
			skipped = append(skipped, fmt.Sprintf("%s: max entries (%d) reached", c.p, o.MaxEntries))
			continue
		}
		if c.p.Addr().Is4() {
			v4 = append(v4, el)
		} else {
			v6 = append(v6, el)
		}
	}
	return v4, v6, skipped
}

func (o *Options) protected(p netip.Prefix) netip.Prefix {
	for _, n := range o.NeverBlock {
		if n.Overlaps(p) {
			return n
		}
	}
	return netip.Prefix{}
}

// Script renders an nft script applying the entries in one transaction.
// full (re)creates the table, chain and sets; otherwise only the set
// contents are replaced, which keeps the rule counters.
func (o *Options) Script(entries []Entry, now time.Time, full bool) (string, []string) {
	v4, v6, skipped := o.Plan(entries, now)
	var b strings.Builder
	t := "inet " + o.Table
	if full {
		match := ""
		if !o.AllPorts {
			ports := make([]string, len(o.Ports))
			for i, p := range o.Ports {
				ports[i] = fmt.Sprint(p)
			}
			match = " meta l4proto { tcp, udp } th dport { " + strings.Join(ports, ", ") + " }"
		}
		// "table {}" then "delete table" makes the delete safe when the
		// table does not exist yet; all of it is one atomic transaction.
		fmt.Fprintf(&b, "table %s {}\ndelete table %s\n", t, t)
		fmt.Fprintf(&b, "table %s {\n", t)
		b.WriteString("\tset v4 { type ipv4_addr; flags interval, timeout; }\n")
		b.WriteString("\tset v6 { type ipv6_addr; flags interval, timeout; }\n")
		b.WriteString("\tchain prerouting {\n")
		b.WriteString("\t\ttype filter hook prerouting priority -300; policy accept;\n")
		fmt.Fprintf(&b, "\t\tip saddr @v4%s counter drop comment \"tempeh blocklist\"\n", match)
		fmt.Fprintf(&b, "\t\tip6 saddr @v6%s counter drop comment \"tempeh blocklist\"\n", match)
		b.WriteString("\t}\n}\n")
	} else {
		fmt.Fprintf(&b, "flush set %s v4\nflush set %s v6\n", t, t)
	}
	writeElements(&b, t, "v4", v4)
	writeElements(&b, t, "v6", v6)
	return b.String(), skipped
}

// Applied is what the enforcer last put into the kernel: each range and
// when its kernel timeout ends.
type Applied map[netip.Prefix]time.Time

func appliedOf(v4, v6 []element, now time.Time) Applied {
	a := make(Applied, len(v4)+len(v6))
	for _, e := range append(v4, v6...) {
		a[e.prefix] = now.Add(e.timeout)
	}
	return a
}

// FullScript is Script(full=true) plus the resulting kernel state.
func (o *Options) FullScript(entries []Entry, now time.Time) (string, Applied, []string) {
	v4, v6, _ := o.Plan(entries, now)
	script, skipped := o.Script(entries, now, true)
	return script, appliedOf(v4, v6, now), skipped
}

// Update returns a script that turns prev into the desired state with as
// few element changes as possible, instead of rewriting whole sets: a
// change to a 100k-entry list costs one element, not 100k. It is empty when
// nothing needs to change. Entries are refreshed (delete and re-add, which
// works on every kernel) when their expiry moved by more than five minutes
// or their kernel timeout is running out; deleting an element that already
// timed out would fail the transaction, so near-expired ones are left alone.
func (o *Options) Update(prev Applied, entries []Entry, now time.Time) (string, Applied, []string) {
	v4, v6, skipped := o.Plan(entries, now)
	want := appliedOf(v4, v6, now)
	next := make(Applied, len(want))
	t := "inet " + o.Table
	var del, add [2][]element // index 0: v4, 1: v6
	idx := func(p netip.Prefix) int {
		if p.Addr().Is4() {
			return 0
		}
		return 1
	}
	alive := func(exp time.Time) bool { return exp.After(now.Add(2 * time.Second)) }
	for p, exp := range prev {
		if _, ok := want[p]; !ok && alive(exp) {
			del[idx(p)] = append(del[idx(p)], element{prefix: p})
		}
	}
	for _, e := range append(v4, v6...) {
		wantExp := want[e.prefix]
		prevExp, had := prev[e.prefix]
		switch {
		case !had || !alive(prevExp):
			add[idx(e.prefix)] = append(add[idx(e.prefix)], e)
			next[e.prefix] = wantExp
		case wantExp.Sub(prevExp) > 5*time.Minute || prevExp.Sub(now) < o.MaxTTL/4 && wantExp.After(prevExp.Add(time.Minute)):
			del[idx(e.prefix)] = append(del[idx(e.prefix)], element{prefix: e.prefix})
			add[idx(e.prefix)] = append(add[idx(e.prefix)], e)
			next[e.prefix] = wantExp
		default:
			next[e.prefix] = prevExp // unchanged in the kernel
		}
	}
	var b strings.Builder
	for i, set := range []string{"v4", "v6"} {
		writeDeletes(&b, t, set, del[i])
	}
	for i, set := range []string{"v4", "v6"} {
		writeElements(&b, t, set, add[i])
	}
	return b.String(), next, skipped
}

func writeDeletes(b *strings.Builder, table, set string, els []element) {
	const chunk = 5000
	for i := 0; i < len(els); i += chunk {
		part := els[i:min(i+chunk, len(els))]
		items := make([]string, len(part))
		for j, e := range part {
			items[j] = e.prefix.String()
		}
		fmt.Fprintf(b, "delete element %s %s { %s }\n", table, set, strings.Join(items, ", "))
	}
}

func writeElements(b *strings.Builder, table, set string, els []element) {
	const chunk = 5000 // keep individual commands a reasonable size
	for i := 0; i < len(els); i += chunk {
		part := els[i:min(i+chunk, len(els))]
		items := make([]string, len(part))
		for j, e := range part {
			items[j] = fmt.Sprintf("%s timeout %ds", e.prefix, int(e.timeout/time.Second))
		}
		fmt.Fprintf(b, "add element %s %s { %s }\n", table, set, strings.Join(items, ", "))
	}
}

// DeleteScript removes the table (and with it every block).
func (o *Options) DeleteScript() string {
	t := "inet " + o.Table
	return fmt.Sprintf("table %s {}\ndelete table %s\n", t, t)
}
