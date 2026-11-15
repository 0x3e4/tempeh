package state

import (
	"net/netip"
	"slices"
	"sort"
)

// banIndex finds the bans that cover a request without going through all
// of them: ip and cidr bans by their prefix (a lookup per prefix length in
// use, longest first, so the narrowest ban answers), ja4 and swarm bans by
// their value. It is rebuilt whenever the set of bans changes, which is
// rare next to the lookups every request makes.
type banIndex struct {
	byPrefix     map[netip.Prefix][]*Ban
	lens4, lens6 []int // the prefix lengths in use, longest first
	ja4          map[string][]*Ban
	swarm        map[string][]*Ban
}

// indexBans builds the index of m. Within a key, bans are in the order
// they were made, so the same request always meets the same ban.
func indexBans(m map[string]*Ban) banIndex {
	idx := banIndex{byPrefix: map[netip.Prefix][]*Ban{}, ja4: map[string][]*Ban{}, swarm: map[string][]*Ban{}}
	seen4, seen6 := map[int]bool{}, map[int]bool{}
	for _, ban := range m {
		switch ban.Kind {
		case "ip", "cidr":
			p := ban.prefix
			idx.byPrefix[p] = append(idx.byPrefix[p], ban)
			if p.Addr().Is4() {
				seen4[p.Bits()] = true
			} else {
				seen6[p.Bits()] = true
			}
		case "ja4":
			idx.ja4[ban.Value] = append(idx.ja4[ban.Value], ban)
		case "swarm":
			idx.swarm[ban.swarm] = append(idx.swarm[ban.swarm], ban)
		}
	}
	longestFirst := func(seen map[int]bool) []int {
		out := make([]int, 0, len(seen))
		for l := range seen {
			out = append(out, l)
		}
		sort.Sort(sort.Reverse(sort.IntSlice(out)))
		return out
	}
	idx.lens4, idx.lens6 = longestFirst(seen4), longestFirst(seen6)
	for _, group := range []map[string][]*Ban{idx.ja4, idx.swarm} {
		for _, list := range group {
			slices.SortFunc(list, byCreated)
		}
	}
	for _, list := range idx.byPrefix {
		slices.SortFunc(list, byCreated)
	}
	return idx
}

func byCreated(a, b *Ban) int {
	if c := a.Created.Compare(b.Created); c != 0 {
		return c
	}
	if a.ID < b.ID {
		return -1
	}
	if a.ID > b.ID {
		return 1
	}
	return 0
}

// find is the first active ban covering who: an address ban (the
// narrowest), else a ja4 ban, else a swarm ban.
func (idx *banIndex) find(who Identity, active func(*Ban) bool) *Ban {
	if addr := who.Addr.Unmap(); addr.IsValid() {
		lens := idx.lens6
		if addr.Is4() {
			lens = idx.lens4
		}
		for _, l := range lens {
			p, err := addr.Prefix(l)
			if err != nil {
				continue
			}
			for _, ban := range idx.byPrefix[p] {
				if active(ban) {
					return ban
				}
			}
		}
	}
	if who.JA4 != "" {
		for _, ban := range idx.ja4[who.JA4] {
			if active(ban) {
				return ban
			}
		}
	}
	if who.Swarm != "" {
		for _, ban := range idx.swarm[who.Swarm] {
			if active(ban) && (ban.host == "" || ban.host == who.Host) {
				return ban
			}
		}
	}
	return nil
}
