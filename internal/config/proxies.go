package config

import (
	"fmt"
	"net/netip"
	"os"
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

// ProxyProof is how a named proxy's request shows it came through your own
// account with it: the proxy sets Header to a secret on every request it
// passes to tempeh (a Cloudflare Transform Rule, a CloudFront custom origin
// header). Its ranges alone do not say so: every customer's requests come
// from them, and a Cloudflare Worker can open a connection from them with
// any X-Forwarded-For.
type ProxyProof struct {
	Header string `yaml:"header"`
	// SecretFile holds the secret, or two, one a line: the one in use and
	// the next, while the proxy is changed over to it.
	SecretFile string `yaml:"secret_file"`
	// Require: a request without the proof is not taken as the proxy's.
	// Until a worker has seen the proof once it warns instead, so a proxy
	// not set up yet does not turn every visitor into the proxy's address.
	Require bool     `yaml:"require"`
	Secrets []string `yaml:"-"` // from secret_file
}

// minProofSecret is the shortest secret proxy_proof takes: anything
// shorter could be guessed.
const minProofSecret = 24

// proofHeadersRefused are headers a proof must not use: the ones that say
// where a request comes from or carry a person's credentials, and tempeh's
// own.
var proofHeadersRefused = []string{"host", "forwarded", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip",
	"true-client-ip", "cdn-loop", "via", "cookie", "authorization", "proxy-authorization", "content-length", "content-type",
	"connection", "transfer-encoding", "te", "upgrade", "user-agent", "accept", "origin", "referer", "cache-control", "pragma",
	"range", "priority", "dnt", "x-requested-with"}

// proofPrefixesRefused: headers the proxy sets itself and will not let a
// rule set (Cloudflare's cf-), and the browser's own.
var proofPrefixesRefused = []string{"cf-", "x-cf-", "accept-", "if-", "sec-", "x-tempeh-"}

// loadProxyProof checks proxy_proof and reads its secrets.
func (c *Config) loadProxyProof() error {
	out := make(map[string]ProxyProof, len(c.ProxyProof))
	for name, p := range c.ProxyProof {
		n := strings.ToLower(name)
		if _, twice := out[n]; twice {
			return fmt.Errorf("proxy_proof: %s is named twice", n)
		}
		if _, ok := namedProxies[n]; !ok {
			return fmt.Errorf("proxy_proof: %q is not a proxy tempeh knows by name (cloudflare)", name)
		}
		if !slices.ContainsFunc(c.TrustedProxies, func(s string) bool { return strings.EqualFold(strings.TrimSpace(s), n) }) {
			return fmt.Errorf("proxy_proof.%s: %s is not in trusted_proxies", name, n)
		}
		h := strings.ToLower(strings.TrimSpace(p.Header))
		switch {
		case !validHeaderName(h):
			return fmt.Errorf("proxy_proof.%s.header: %q is not a header name", name, p.Header)
		case slices.Contains(proofHeadersRefused, h) || slices.ContainsFunc(proofPrefixesRefused, func(p string) bool { return strings.HasPrefix(h, p) }) ||
			strings.EqualFold(h, c.JA4Header) || strings.EqualFold(h, c.GeoIP.Header):
			return fmt.Errorf("proxy_proof.%s.header: %s carries something else; name a header of its own, such as X-Origin-Proof", name, p.Header)
		}
		if p.SecretFile == "" {
			return fmt.Errorf("proxy_proof.%s: secret_file is missing", name)
		}
		data, err := os.ReadFile(p.SecretFile)
		if err != nil {
			return fmt.Errorf("proxy_proof.%s.secret_file: %w", name, err)
		}
		p.Secrets = nil
		for _, l := range strings.Split(string(data), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				p.Secrets = append(p.Secrets, l)
			}
		}
		switch {
		case len(p.Secrets) == 0 || len(p.Secrets) > 2:
			return fmt.Errorf("proxy_proof.%s.secret_file: one secret a line, one or two of them", name)
		case slices.ContainsFunc(p.Secrets, func(s string) bool { return len(s) < minProofSecret }):
			return fmt.Errorf("proxy_proof.%s.secret_file: a secret of %d characters at least (openssl rand -hex 32)", name, minProofSecret)
		}
		p.Header = h
		out[n] = p
		// The secret is not to be kept: decisions, logs and shared links
		// never show this header.
		if !slices.Contains(c.Events.Redact, h) {
			c.Events.Redact = append(c.Events.Redact, h)
		}
	}
	c.ProxyProof = out
	return nil
}

// Proof is proxy_proof for the named proxy name ("cloudflare").
func (c *Config) Proof(name string) (ProxyProof, bool) {
	p, ok := c.ProxyProof[name]
	return p, ok
}

// NamedProxies are the proxies trusted_proxies names (cloudflare), each once.
func (c *Config) NamedProxies() []string {
	var out []string
	for _, r := range c.trusted {
		if r.name != "trusted" && !slices.Contains(out, r.name) {
			out = append(out, r.name)
		}
	}
	return out
}
