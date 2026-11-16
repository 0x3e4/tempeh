package edge

import (
	"maps"
	"net/netip"
	"strings"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/privacy"
)

// With privacy.addresses: pseudonymize, what tempeh keeps, ships and shows
// names clients by pseudonym (package privacy): the event log and its
// copies (the ring, Redis, log shipping), the stats, the logs and alerts,
// the counts shared through Redis. Deciding still uses the address, in
// memory, for the request at hand; bans and the kernel blocklist hold the
// addresses they block.

// addressHeaders are the request headers that carry client addresses.
var addressHeaders = []string{"x-forwarded-for", "x-real-ip", "forwarded", "cf-connecting-ip", "cf-connecting-ipv6",
	"true-client-ip", "x-client-ip", "fastly-client-ip", "x-cluster-client-ip", "x-original-forwarded-for"}

// shown is an address (or network) as tempeh keeps and shows it: itself,
// or its pseudonym.
func (s *Server) shown(addr string) string { return s.Privacy.Of(addr) }

// pseudonymize puts pseudonyms in an event's addresses before it is
// recorded. The headers are copied first: the request still holds them.
func (s *Server) pseudonymize(ev *events.Event) {
	if s.Privacy == nil {
		return
	}
	r := &ev.Request
	r.ClientIP = s.Privacy.Of(r.ClientIP)
	r.Client.Net = s.Privacy.Of(r.Client.Net)
	copied := false
	for _, h := range addressHeaders {
		v, ok := r.Headers[h]
		if !ok {
			continue
		}
		if !copied {
			r.Headers, copied = maps.Clone(r.Headers), true
		}
		r.Headers[h] = s.pseudonymizeText(v)
	}
}

// pseudonymizeText replaces every address in a header value (a list, a
// Forwarded header, an address with its port) with its pseudonym. These
// addresses are not remembered for resolving: anyone can send thousands in
// one X-Forwarded-For, and the client's own (ClientIP) is.
func (s *Server) pseudonymizeText(v string) string {
	var b strings.Builder
	addrChar := func(c byte) bool {
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.'
	}
	for i := 0; i < len(v); {
		if !addrChar(v[i]) {
			b.WriteByte(v[i])
			i++
			continue
		}
		j := i
		for j < len(v) && addrChar(v[j]) {
			j++
		}
		run := v[i:j]
		switch {
		case !strings.ContainsAny(run, ".:"):
			b.WriteString(run)
		default:
			if a, err := netip.ParseAddr(run); err == nil {
				b.WriteString(s.Privacy.Name(a.String()))
			} else if ap, err := netip.ParseAddrPort(run); err == nil {
				b.WriteString(s.Privacy.Name(ap.Addr().String()))
			} else {
				b.WriteString(run)
			}
		}
		i = j
	}
	return b.String()
}

// clientName and clientOf are what the per-client counts are shared under
// through Redis: the client's pseudonym, and back, for a client this
// worker saw today or yesterday.
func (s *Server) clientName(k netip.Addr) string { return s.Privacy.Of(k.String()) }

func (s *Server) clientOf(name string) (netip.Addr, bool) {
	if privacy.IsPseudonym(name) {
		return s.Privacy.Address(name)
	}
	a, err := netip.ParseAddr(name)
	return a, err == nil
}
