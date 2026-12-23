package config

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/onion"
)

// proxyNames are the names of namedProxies (proxies_list.go), for messages.
func proxyNames() string {
	names := make([]string, 0, len(namedProxies))
	for n := range namedProxies {
		names = append(names, n)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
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
			return nil, fmt.Errorf("%w (or a proxy by name: %s)", err, proxyNames())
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
// header, a Fastly request header). Its ranges alone do not say so: every
// customer's requests come from them, and a Cloudflare Worker can open a
// connection from them with any X-Forwarded-For.
type ProxyProof struct {
	Header string `yaml:"header"`
	// SecretFile holds the secret, or two, one a line: the one in use and
	// the next, while the proxy is changed over to it.
	SecretFile string `yaml:"secret_file"`
	// Require: a request without the proof is not taken as the proxy's.
	// Until a worker has seen the proof once, a request without one is
	// taken, so a proxy not set up yet does not turn every visitor into the
	// proxy's address; one with a wrong proof never is.
	Require bool `yaml:"require"`
	// ClientHeader names a header the proxy sets to the visitor's address
	// alone, read in place of X-Forwarded-For: Fastly appends to that only
	// over TLS and, shielding, writes its edge's address after the
	// visitor's. Required for fastly.
	ClientHeader string   `yaml:"client_header"`
	Secrets      []string `yaml:"-"` // from secret_file
}

// clientHeadersRefused are headers client_header must not name: those
// that carry a list or something else, besides proofHeadersRefused.
var clientHeadersRefused = []string{"x-forwarded-for", "forwarded", "via", "host", "cookie", "authorization",
	"proxy-authorization", "content-length", "content-type", "connection", "transfer-encoding", "te", "upgrade",
	"user-agent"}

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

// proofPrefixesRefused: headers the proxies set themselves and will not
// let a rule set (Cloudflare's cf-, CloudFront's cloudfront-, x-amz- and
// x-edge-, Fastly's fastly-, Bunny's cdn-), and the browser's own.
var proofPrefixesRefused = []string{"cf-", "x-cf-", "cloudfront-", "x-amz-", "x-edge-", "fastly-", "cdn-", "accept-", "if-", "sec-", "x-tempeh-"}

// loadProxyProof checks proxy_proof and reads its secrets.
func (c *Config) loadProxyProof() error {
	out := make(map[string]ProxyProof, len(c.ProxyProof))
	for name, p := range c.ProxyProof {
		n := strings.ToLower(name)
		if _, twice := out[n]; twice {
			return fmt.Errorf("proxy_proof: %s is named twice", n)
		}
		if _, ok := namedProxies[n]; !ok {
			return fmt.Errorf("proxy_proof: %q is not a proxy tempeh knows by name (%s)", name, proxyNames())
		}
		if !slices.ContainsFunc(c.TrustedProxies, func(s string) bool { return strings.EqualFold(strings.TrimSpace(s), n) }) {
			return fmt.Errorf("proxy_proof.%s: %s is not in trusted_proxies", name, n)
		}
		h, err := c.proofHeader(p.Header, "X-Origin-Proof")
		if err != nil {
			return fmt.Errorf("proxy_proof.%s.header: %w", name, err)
		}
		if p.SecretFile == "" {
			return fmt.Errorf("proxy_proof.%s: secret_file is missing", name)
		}
		if p.Secrets, err = proofSecrets(p.SecretFile); err != nil {
			return fmt.Errorf("proxy_proof.%s.secret_file: %w", name, err)
		}
		ch := strings.ToLower(strings.TrimSpace(p.ClientHeader))
		switch {
		case ch == "" && n == "fastly":
			return fmt.Errorf("proxy_proof.fastly: client_header is missing: Fastly passes on the X-Forwarded-For a visitor writes over plain HTTP, so have it set a header of its own to client.ip (docs/behind-a-cdn.md)")
		case ch == "":
		case ch == "cloudfront-viewer-address":
			return fmt.Errorf("proxy_proof.%s.client_header: CloudFront writes the address with its port there; it appends the visitor to X-Forwarded-For, so leave client_header out", name)
		case !validHeaderName(ch) || strings.Contains(ch, "_"):
			return fmt.Errorf("proxy_proof.%s.client_header: %q is not a header name (spelled with \"-\", never \"_\")", name, p.ClientHeader)
		case ch == h || slices.Contains(clientHeadersRefused, ch) || strings.HasPrefix(ch, "x-tempeh-") ||
			strings.EqualFold(ch, c.JA4Header) || strings.EqualFold(ch, c.GeoIP.Header):
			return fmt.Errorf("proxy_proof.%s.client_header: %s carries something else; name the header the proxy sets to the visitor's address", name, p.ClientHeader)
		}
		p.Header, p.ClientHeader = h, ch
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

// proofHeader checks the header a proof's secret comes in and returns it in
// lower case; example is a name to suggest.
func (c *Config) proofHeader(name, example string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(name))
	switch {
	case !validHeaderName(h) || strings.Contains(h, "_"):
		return "", fmt.Errorf("%q is not a header name (spelled with \"-\", never \"_\")", name)
	case len(h) > 128:
		return "", errors.New("at most 128 characters")
	case slices.Contains(proofHeadersRefused, h) || slices.ContainsFunc(proofPrefixesRefused, func(p string) bool { return strings.HasPrefix(h, p) }) ||
		strings.EqualFold(h, c.JA4Header) || strings.EqualFold(h, c.GeoIP.Header):
		return "", fmt.Errorf("%s carries something else; name a header of its own, such as %s", name, example)
	}
	return h, nil
}

// proofSecrets reads a proof's secret_file: one secret a line, the one in
// use and, while it is changed, the next.
func proofSecrets(file string) ([]string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var secrets []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			secrets = append(secrets, l)
		}
	}
	switch {
	case len(secrets) == 0 || len(secrets) > 2:
		return nil, errors.New("one secret a line, one or two of them")
	case slices.ContainsFunc(secrets, func(s string) bool { return len(s) < minProofSecret }):
		return nil, fmt.Errorf("a secret of %d characters at least (openssl rand -hex 32)", minProofSecret)
	}
	return secrets, nil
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

// BuiltInRanges are the ranges of every proxy tempeh knows by name, as
// this release carries them.
func BuiltInRanges() map[string][]netip.Prefix {
	out := make(map[string][]netip.Prefix, len(namedProxies))
	for n, rs := range namedProxies {
		for _, r := range rs {
			out[n] = append(out[n], netip.MustParsePrefix(r))
		}
	}
	return out
}

// UnprovenProxies are the CDNs tempeh knows that it takes at their word, by
// name: trusted_proxies holds their ranges, and no proof is required. Every
// customer of one can then name any address as the client. Given as
// addresses a CDN's ranges have no proof, unless its name is there too: that
// wins.
func (c *Config) UnprovenProxies() []string {
	var out []string
	for _, n := range slices.Sorted(maps.Keys(namedProxies)) {
		if p, ok := c.ProxyProof[n]; ok && p.Require {
			continue
		}
		if slices.ContainsFunc(c.trusted, func(r proxyRange) bool {
			return r.name == n || r.name == "trusted" && slices.ContainsFunc(namedProxies[n], func(s string) bool {
				return r.prefix.Overlaps(netip.MustParsePrefix(s))
			})
		}) {
			out = append(out, n)
		}
	}
	return out
}

// RefreshedProxies are the named proxies of trusted_proxies whose proof is
// required: their ranges are refreshed while tempeh runs (proxy_lists), as
// a list forged on its way adds addresses that name no client without the
// secret.
func (c *Config) RefreshedProxies() []string {
	var out []string
	for _, n := range c.NamedProxies() {
		if p, ok := c.ProxyProof[n]; ok && p.Require {
			out = append(out, n)
		}
	}
	return out
}
