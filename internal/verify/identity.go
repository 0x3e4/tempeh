package verify

import (
	"net/netip"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/netguard"
)

// Identity confirms what clients claim, with whatever the operator
// documents: published address lists, reverse DNS and Web Bot Auth
// signatures. Each part may be nil.
type Identity struct {
	DNS        *Verifier
	Ranges     *Ranges
	Signatures *Signatures
	// Relay reports whether an address is a proxy's that passes on others'
	// requests (a CDN's): one that says nothing about who asks. May be nil.
	Relay func(netip.Addr) bool
}

// Bot implements classify.Verifier: the address lists first (no lookup),
// then reverse DNS for the crawlers that document it.
func (id *Identity) Bot(bot string, r *engine.Request) (by string, known, refuted bool) {
	addr, err := netip.ParseAddr(r.ClientIP)
	if err != nil {
		return "", false, false
	}
	addr = addr.Unmap()
	if id.Ranges != nil {
		ok, k := id.Ranges.Contains(bot, addr)
		if ok {
			return "ip_ranges", true, false
		}
		known = k
	}
	dns := Unknown
	if _, documented := Domains[bot]; documented && id.DNS != nil {
		if dns = id.DNS.Verify(bot, r.ClientIP); dns == Confirmed {
			return "dns", true, false
		}
		known = true
	}
	return "", known, known && id.refuted(bot, addr, dns, r)
}

// refuted reports whether a claim that was not confirmed is known to be
// false. That takes an answer: the operator's current lists without the
// address, or a name that is someone else's. Without an answer nothing is
// refuted: a real crawler turned away costs a site its place in the search.
//
// And the address has to be the client's. A private one and a CDN's are a
// proxy's that trusted_proxies lacks. So is one that forwards for the bot
// itself: anyone can write that, and gets no further with it than without
// the bot's name.
func (id *Identity) refuted(bot string, addr netip.Addr, dns Answer, r *engine.Request) bool {
	if dns != Other && (id.Ranges == nil || !id.Ranges.Current(bot, time.Now())) {
		return false
	}
	return netguard.Public(addr) == "" && (id.Relay == nil || !id.Relay(addr)) && !id.forwards(bot, r.Header("x-forwarded-for"))
}

// maxForwarded bounds the addresses forwards looks at.
const maxForwarded = 16

// forwards reports whether an X-Forwarded-For names an address in the bot's
// published lists.
func (id *Identity) forwards(bot, xff string) bool {
	if xff == "" || id.Ranges == nil {
		return false
	}
	for _, s := range strings.SplitN(xff, ",", maxForwarded+1)[:min(maxForwarded, strings.Count(xff, ",")+1)] {
		s = strings.TrimSpace(s)
		a, err := netip.ParseAddr(s)
		if err != nil {
			ap, err := netip.ParseAddrPort(s)
			if err != nil {
				continue
			}
			a = ap.Addr()
		}
		if ok, _ := id.Ranges.Contains(bot, a); ok {
			return true
		}
	}
	return false
}

// Signature implements classify.Verifier.
func (id *Identity) Signature(r *engine.Request) (classify.Agent, bool) {
	if id.Signatures == nil {
		return classify.Agent{}, false
	}
	return id.Signatures.Verify(r)
}
