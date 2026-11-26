package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/onion"
)

// Proxies tempeh knows by name, for trusted_proxies: the addresses they
// publish for the requests they pass on. Built in, updated with tempeh's
// releases: fetched at run time, whoever could change the list could set
// X-Forwarded-For.
var namedProxies = map[string][]string{
	// https://www.cloudflare.com/ips-v4 and /ips-v6
	"cloudflare": {
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
		"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
		"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
		"2a06:98c0::/29", "2c0f:f248::/32",
	},
}

// proxyRange is a range of trusted_proxies and the proxy's name: a named
// one's ("cloudflare"), or "trusted" for one given as an address.
type proxyRange struct {
	prefix netip.Prefix
	name   string
}

// parseProxies reads trusted_proxies: addresses, ranges, and the names of
// namedProxies.
func parseProxies(list []string) ([]proxyRange, error) {
	var out []proxyRange
	for _, s := range list {
		s = strings.TrimSpace(s)
		if ranges, ok := namedProxies[strings.ToLower(s)]; ok {
			for _, r := range ranges {
				out = append(out, proxyRange{netip.MustParsePrefix(r), strings.ToLower(s)})
			}
			continue
		}
		ps, err := parsePrefixes("trusted_proxies", []string{s})
		if err != nil {
			return nil, fmt.Errorf("%w (or a proxy by name: cloudflare)", err)
		}
		out = append(out, proxyRange{ps[0], "trusted"})
	}
	return out, nil
}

// Proxy is the name of the trusted proxy a connection comes from:
// "cloudflare" for one of its addresses, "trusted" for another of
// trusted_proxies, "" for none (a client connected to tempeh itself). A
// named range wins over an address given that also holds it.
func (c *Config) Proxy(a netip.Addr) string {
	a = a.Unmap()
	if onion.Circuit(a) {
		return ""
	}
	name := ""
	for _, r := range c.trusted {
		if r.prefix.Contains(a) && (name == "" || name == "trusted") {
			name = r.name
		}
	}
	return name
}

// Trusted reports whether a connection from a comes from a trusted proxy:
// one that may say who the client is (X-Forwarded-For) and its JA4.
func (c *Config) Trusted(a netip.Addr) bool { return c.Proxy(a) != "" }

// LockedHosts are the hosts of origin_lock, normalized, for HostMatches:
// only to be reached through a trusted proxy.
func (c *Config) LockedHosts() []string { return c.originLock }

// ProxyProtocolPeer reports whether a connection from a may speak the
// PROXY protocol: an address given in trusted_proxies (a load balancer of
// your own), never a named proxy's range. Cloudflare's ranges vouch for
// Cloudflare, not for you: a connection anyone opens from them (a Worker's
// TCP socket) could otherwise name any address as the client.
func (c *Config) ProxyProtocolPeer(a netip.Addr) bool {
	a = a.Unmap()
	if onion.Circuit(a) {
		return false
	}
	for _, r := range c.trusted {
		if r.name == "trusted" && r.prefix.Contains(a) {
			return true
		}
	}
	return false
}

// LocksAll reports whether origin_lock holds "*": every host.
func (c *Config) LocksAll() bool { return slices.Contains(c.originLock, "*") }
