package edgepush

import (
	"net/netip"
	"slices"
	"sort"
)

// ranges are networks to look overlaps up in, merged and sorted: a ban
// list of thousands is held against a CDN's hundreds of ranges.
type ranges struct{ v4, v6 []span }

type span struct{ from, to netip.Addr }

func newRanges(list []netip.Prefix) ranges {
	var r ranges
	for _, p := range list {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if !p.IsValid() {
			continue
		}
		p = p.Masked()
		s := span{p.Addr(), lastAddr(p)}
		if p.Addr().Is4() {
			r.v4 = append(r.v4, s)
		} else {
			r.v6 = append(r.v6, s)
		}
	}
	r.v4, r.v6 = merge(r.v4), merge(r.v6)
	return r
}

func merge(list []span) []span {
	slices.SortFunc(list, func(a, b span) int { return a.from.Compare(b.from) })
	out := list[:0]
	for _, s := range list {
		if n := len(out); n > 0 && s.from.Compare(out[n-1].to) <= 0 {
			if s.to.Compare(out[n-1].to) > 0 {
				out[n-1].to = s.to
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// overlap reports whether p, a masked network, shares an address with one
// of them.
func (r ranges) overlap(p netip.Prefix) bool {
	list := r.v6
	if p.Addr().Is4() {
		list = r.v4
	}
	to := lastAddr(p)
	i := sort.Search(len(list), func(i int) bool { return list[i].from.Compare(to) > 0 })
	return i > 0 && list[i-1].to.Compare(p.Addr()) >= 0
}

// lastAddr is the last address of a masked network.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
