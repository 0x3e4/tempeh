package edge

import (
	"maps"
	"net/netip"
	"slices"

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
	"true-client-ip", "x-client-ip", "fastly-client-ip", "x-cluster-client-ip", "x-original-forwarded-for", "cloudfront-viewer-address"}

// IsAddressHeader says whether name (lowercase) is a header that carries
// client addresses: one whose addresses an event holds as pseudonyms with
// privacy.addresses: pseudonymize.
func IsAddressHeader(name string) bool { return slices.Contains(addressHeaders, name) }

// AddressHeader is IsAddressHeader, and a client_header of proxy_proof too.
func (s *Server) AddressHeader(name string) bool {
	return IsAddressHeader(name) || slices.ContainsFunc(s.addressHeaders(), func(h string) bool { return h == name })
}

// addressHeaders are addressHeaders and the client_headers of proxy_proof.
func (s *Server) addressHeaders() []string {
	headers := addressHeaders
	for _, p := range s.cfg.ProxyProof {
		if p.ClientHeader != "" && !slices.Contains(headers, p.ClientHeader) {
			headers = append(slices.Clip(headers), p.ClientHeader) // lowercase
		}
	}
	return headers
}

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
	for _, h := range s.addressHeaders() {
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
func (s *Server) pseudonymizeText(v string) string { return s.Privacy.Text(v) }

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
