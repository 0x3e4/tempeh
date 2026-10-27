package verify

import (
	"net/netip"

	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/engine"
)

// Identity confirms what clients claim, with whatever the operator
// documents: published address lists, reverse DNS and Web Bot Auth
// signatures. Each part may be nil.
type Identity struct {
	DNS        *Verifier
	Ranges     *Ranges
	Signatures *Signatures
}

// Bot implements classify.Verifier: the address lists first (no lookup),
// then reverse DNS for the crawlers that document it.
func (id *Identity) Bot(bot, ip string) (by string, known bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	if id.Ranges != nil {
		ok, k := id.Ranges.Contains(bot, addr)
		if ok {
			return "ip_ranges", true
		}
		known = k
	}
	if _, documented := Domains[bot]; documented && id.DNS != nil {
		if id.DNS.Verify(bot, ip) {
			return "dns", true
		}
		known = true
	}
	return "", known
}

// Signature implements classify.Verifier.
func (id *Identity) Signature(r *engine.Request) (classify.Agent, bool) {
	if id.Signatures == nil {
		return classify.Agent{}, false
	}
	return id.Signatures.Verify(r)
}
