// Package onion knows the addresses Tor gives an onion service's clients.
//
// With HiddenServiceExportCircuitID haproxy, tor starts every connection it
// passes to the service with a PROXY protocol v1 header whose source is
// fc00:dead:beef:4dad::/96 plus the 32-bit id of the client's circuit
// (spec.torproject.org/haproxy-proxy.html). That address is no network a
// client owns: each circuit is a client of its own, a client with a new
// circuit is a new one, and the circuits of all visitors share the prefix.
package onion

import (
	"net/netip"
	"strings"
)

// Location is the base of an Onion-Location header for an onion service:
// a v3 name (56 letters a-z and digits 2-7, then .onion, with a subdomain
// or not), alone or after http:// or https://, without a path, a port or
// anything else. It returns the scheme and name in lowercase
// (http://<name>.onion when no scheme was given: listen.onion speaks
// plain HTTP, the onion service is the encryption), or false.
func Location(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	scheme := "http://"
	for _, p := range []string{"http://", "https://"} {
		if rest, ok := strings.CutPrefix(s, p); ok {
			scheme, s = p, rest
			break
		}
	}
	s = strings.TrimSuffix(s, "/")
	name, ok := strings.CutSuffix(s, ".onion")
	if !ok || len(name) > 253 {
		return "", false
	}
	labels := strings.Split(name, ".")
	if len(labels[len(labels)-1]) != 56 {
		return "", false
	}
	for i, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", false
		}
		for _, r := range l {
			switch {
			case i == len(labels)-1 && (r >= 'a' && r <= 'z' || r >= '2' && r <= '7'):
			case i < len(labels)-1 && (r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-'):
			default:
				return "", false
			}
		}
	}
	return scheme + s, true
}

// Circuits is the prefix of the addresses tor gives circuits.
var Circuits = netip.MustParsePrefix("fc00:dead:beef:4dad::/96")

// Country is what client.country says for a circuit: Cloudflare's code for
// Tor, so a rule on "T1" covers Tor behind Cloudflare and onion visitors.
const Country = "T1"

// Circuit reports whether a is the address of a Tor circuit.
func Circuit(a netip.Addr) bool { return Circuits.Contains(a.Unmap()) }

// Within reports whether every address of p is a circuit: a ban the kernel
// can do nothing with, since it sees tor's packets, not the circuit's.
func Within(p netip.Prefix) bool {
	return p.IsValid() && p.Bits() >= Circuits.Bits() && Circuits.Contains(p.Addr())
}

// Prefix is the range a client is counted under when clients are grouped
// by bits (64 for IPv6, ...): a circuit is always one address of its own,
// since the others in its /64 are other visitors. An IPv4 address (mapped
// or not) is grouped by at most 32 bits.
func Prefix(a netip.Addr, bits int) netip.Prefix {
	a = a.Unmap()
	switch {
	case Circuit(a):
		bits = 128
	case a.Is4():
		bits = min(bits, 32)
	}
	p, _ := a.Prefix(bits)
	return p
}
