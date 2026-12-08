package edge

import (
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"net/netip"
	"net/textproto"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/onion"
)

// tellUpstream adds to the upstream's request what network says to tell
// it of the client (docs "Network"): its country, True-Client-IP, and an
// IPv6 client's pseudo IPv4. h already has X-Forwarded-For and X-Real-IP.
// What a client sent under the same names never reaches the upstream:
// under any of countries (every country header network names), on every
// host, as one host's app may read the header another's sets.
func tellUpstream(h http.Header, n config.Network, countries []string, req *engine.Request) {
	for _, name := range countries {
		dropSpellings(h, name) // X_Country as well: CGI-style servers read it as the same
	}
	if name := n.CountryHeader; name != "" { // one of countries: dropped above
		country := req.Client.Country
		if country == "" {
			country = "XX" // none known, as Cloudflare says it
		}
		h.Set(name, country)
	}
	client := req.ClientIP
	if n.PseudoIPv4 == "add" || n.PseudoIPv4 == "overwrite" {
		if addr, pseudo, ok := pseudoIPv4(req.ClientIP); ok {
			if n.PseudoIPv4 == "add" {
				h.Set("X-Tempeh-Pseudo-IPv4", pseudo.String())
			} else {
				h.Set("X-Tempeh-Client-IPv6", req.ClientIP)
				h.Set("X-Real-IP", pseudo.String())
				// And where a trusted proxy in front named the client: an app
				// that reads CF-Connecting-IP must not find the IPv6 there.
				for _, k := range clientAddrHeaders {
					if vs := h.Values(k); len(vs) > 0 {
						out := make([]string, len(vs))
						for i, v := range vs {
							out[i] = replaceAddr(v, addr, pseudo)
						}
						h[k] = out
					}
				}
				client = pseudo.String()
			}
		}
	}
	if n.TrueClientIP {
		h.Set("True-Client-IP", client)
	}
}

// clientAddrHeaders carry the client's address to the upstream, from
// tempeh (X-Forwarded-For) or a trusted proxy in front (clientSaid). With
// pseudo_ipv4: overwrite, the pseudo IPv4 stands for it in each.
// CF-Connecting-IPv6 is the address itself, by its name.
var clientAddrHeaders = []string{"X-Forwarded-For", "True-Client-Ip", "X-Client-Ip", "Cf-Connecting-Ip",
	"Fastly-Client-Ip", "X-Cluster-Client-Ip", "X-Original-Forwarded-For"}

// dropSpellings takes every spelling of the header name out of h, with
// "_" for "-" too.
func dropSpellings(h http.Header, name string) {
	for k := range h {
		if textproto.CanonicalMIMEHeaderKey(strings.ReplaceAll(k, "_", "-")) == name {
			delete(h, k)
		}
	}
}

// pseudoIPv4 is the IPv4 address an IPv6 client stands for where the
// upstream keeps only IPv4: in the reserved 240.0.0.0/4, which no host
// on the Internet has, from a hash of the client's /64 (a Tor circuit's
// whole address), so all of a network's addresses share it, as tempeh
// counts them. 28 bits: two networks may share one, rarely.
func pseudoIPv4(ip string) (addr, pseudo netip.Addr, ok bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return a, pseudo, false
	}
	if a = a.Unmap().WithZone(""); !a.Is6() {
		return a, pseudo, false
	}
	nw := onion.Prefix(a, 64).Addr().As16()
	sum := sha256.Sum256(append([]byte("tempeh pseudo-ipv4 "), nw[:]...))
	v := binary.BigEndian.Uint32(sum[:4])&0x0FFFFFFF | 0xF0000000
	if v == 0xFFFFFFFF {
		v-- // not the broadcast address
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return a, netip.AddrFrom4(b), true
}

// replaceAddr is the X-Forwarded-For list xff with each entry that is
// addr written as pseudo.
func replaceAddr(xff string, addr, pseudo netip.Addr) string {
	parts := strings.Split(xff, ",")
	for i, p := range parts {
		if a, err := netip.ParseAddr(strings.TrimSpace(p)); err == nil && a.Unmap().WithZone("") == addr {
			parts[i] = pseudo.String()
			if i > 0 {
				parts[i] = " " + parts[i]
			}
		}
	}
	return strings.Join(parts, ",")
}
