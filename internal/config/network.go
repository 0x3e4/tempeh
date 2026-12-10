package config

import (
	"fmt"
	"net/textproto"
	"slices"
	"sort"
	"strings"
)

// NetworkConfig is how requests travel from the client through tempeh to
// the upstream, for what needs more than plain HTTP, and what tempeh tells
// the upstream of the client (docs "Network"). Applied on reload.
type NetworkConfig struct {
	NetworkOptions `yaml:",inline"`
	// Hosts change options for a host or *.domain: the closest name
	// decides, and what it does not name stays as above.
	Hosts map[string]NetworkOptions `yaml:"hosts"`
}

// NetworkOptions are network's settings, for every host or for one.
// Unset (nil) keeps what applies otherwise.
type NetworkOptions struct {
	// GRPC passes gRPC calls (HTTP/2, Content-Type application/grpc) on as
	// gRPC: over HTTP/2 to the upstream, without TLS (h2c) to an http://
	// one; their bodies stream from the start, so a client that streams
	// is never kept waiting; and what tempeh answers itself comes as a
	// gRPC status. Off: such a call goes on as any request, over HTTP/1.1
	// to an http:// upstream, which no gRPC server takes.
	GRPC *bool `yaml:"grpc,omitempty" json:"grpc,omitempty"`
	// CountryHeader names a header that tells the upstream the client's
	// country (client.country): its ISO code, XX where none is known, T1
	// for Tor. "" sends none.
	CountryHeader *string `yaml:"country_header,omitempty" json:"country_header,omitempty"`
	// TrueClientIP sends the client's address as True-Client-IP too, as
	// X-Real-IP has it.
	TrueClientIP *bool `yaml:"true_client_ip,omitempty" json:"true_client_ip,omitempty"`
	// PseudoIPv4 gives an IPv6 client an IPv4 address of the reserved
	// 240.0.0.0/4, the same for its whole /64, for applications that keep
	// only IPv4: off; add (X-Tempeh-Pseudo-IPv4); overwrite (in X-Real-IP,
	// True-Client-IP and X-Forwarded-For, the address itself then in
	// X-Tempeh-Client-IPv6).
	PseudoIPv4 *string `yaml:"pseudo_ipv4,omitempty" json:"pseudo_ipv4,omitempty"`
	// MethodOverride is what becomes of X-HTTP-Method-Override, X-HTTP-Method
	// and X-Method-Override, which some frameworks (Laravel, Symfony,
	// ASP.NET, Express's method-override) run a POST as: drop (the default)
	// takes them away, so the app runs the method tempeh judged; keep
	// passes them on for a POST whose headers agree on one method, and
	// tempeh judges that method.
	MethodOverride *string `yaml:"method_override,omitempty" json:"method_override,omitempty"`
}

// Network is what network says for one host.
type Network struct {
	GRPC           bool
	CountryHeader  string // canonical; "" for none
	TrueClientIP   bool
	PseudoIPv4     string // "off", "add" or "overwrite"
	MethodOverride string // "drop" or "keep"
}

// networkHost is a host's own options, by its normalized pattern.
type networkHost struct {
	host string
	opts NetworkOptions
}

func (c *Config) loadNetwork() error {
	if err := checkNetwork("network", &c.Network.NetworkOptions); err != nil {
		return err
	}
	c.networkHosts = nil
	seen := map[string]string{}
	for h, o := range c.Network.Hosts {
		n, ok := HostPattern(h)
		if !ok || n == "*" {
			return fmt.Errorf("network.hosts: %q is not a host name, an address or *.domain", h)
		}
		if first, dup := seen[n]; dup {
			return fmt.Errorf("network.hosts: %q and %q name the same host", first, h)
		}
		seen[n] = h
		if err := checkNetwork("network.hosts."+h, &o); err != nil {
			return err
		}
		c.networkHosts = append(c.networkHosts, networkHost{n, o})
	}
	c.countryHeaders = nil
	for _, o := range append([]NetworkOptions{c.Network.NetworkOptions}, func() (os []NetworkOptions) {
		for _, h := range c.networkHosts {
			os = append(os, h.opts)
		}
		return os
	}()...) {
		if o.CountryHeader != nil && *o.CountryHeader != "" && !slices.Contains(c.countryHeaders, *o.CountryHeader) {
			c.countryHeaders = append(c.countryHeaders, *o.CountryHeader)
		}
	}
	// The closest first: names before *.domain, a longer domain before a
	// shorter one.
	sort.Slice(c.networkHosts, func(i, j int) bool {
		a, b := c.networkHosts[i].host, c.networkHosts[j].host
		if wa, wb := strings.HasPrefix(a, "*."), strings.HasPrefix(b, "*."); wa != wb {
			return !wa
		}
		if len(a) != len(b) {
			return len(a) > len(b)
		}
		return a < b
	})
	return nil
}

// checkNetwork checks one set of options, and puts the country header's
// name in its canonical form.
func checkNetwork(where string, o *NetworkOptions) error {
	if o.CountryHeader != nil && *o.CountryHeader != "" {
		name, err := countryHeader(*o.CountryHeader)
		if err != nil {
			return fmt.Errorf("%s.country_header: %w", where, err)
		}
		o.CountryHeader = &name
	}
	if o.PseudoIPv4 != nil {
		switch *o.PseudoIPv4 {
		case "off", "add", "overwrite":
		default:
			return fmt.Errorf("%s.pseudo_ipv4: %q is not off, add or overwrite", where, *o.PseudoIPv4)
		}
	}
	if o.MethodOverride != nil && *o.MethodOverride != "drop" && *o.MethodOverride != "keep" {
		return fmt.Errorf("%s.method_override: %q is not drop or keep", where, *o.MethodOverride)
	}
	return nil
}

// CountryHeaderName is name in its canonical form if network.country_header
// may take it, or why not.
func CountryHeaderName(name string) (string, error) { return countryHeader(name) }

// notCountryHeaders are headers that say something else to the upstream,
// or that tempeh sets itself: a country header must not take their place.
var notCountryHeaders = map[string]bool{
	"Host": true, "Connection": true, "Keep-Alive": true, "Te": true, "Trailer": true,
	"Transfer-Encoding": true, "Upgrade": true, "Proxy-Authorization": true, "Proxy-Connection": true,
	"Authorization": true, "Cookie": true, "Origin": true, "Referer": true, "User-Agent": true,
	"Accept": true, "Accept-Encoding": true, "Accept-Language": true, "Forwarded": true,
	"X-Real-Ip": true, "True-Client-Ip": true, "Via": true, "Expect": true, "Range": true,
	// Where a proxy in front names the client or the path it asked for
	// (edge clientSaid): an app that reads its address there would read
	// a country, on every host, as the names are dropped on all.
	"X-Client-Ip": true, "Cf-Connecting-Ip": true, "Cf-Connecting-Ipv6": true, "Fastly-Client-Ip": true,
	"X-Cluster-Client-Ip": true, "X-Original-Forwarded-For": true, "X-Original-Url": true, "X-Rewrite-Url": true,
	"X-Remote-Addr": true, "X-Remote-Ip": true,
	// Who the visitor is, as a proxy that signed them in tells the app
	// (cache credentialHeaders): every client would be the user "AT".
	"X-Api-Key": true, "Api-Key": true, "X-Auth-Token": true, "X-Access-Token": true, "X-Id-Token": true,
	"Remote-User": true, "Remote-Email": true, "Remote-Groups": true, "Remote-Name": true, "X-Remote-User": true,
	"X-Webauth-User": true, "X-Authenticated-User": true, "X-User": true, "X-User-Id": true, "X-Email": true,
	"X-Amz-Security-Token": true,
}

// countryHeader is name in its canonical form, if it may carry the
// country: a header name of its own, not one of HTTP's, nor one tempeh
// sets otherwise.
func countryHeader(name string) (string, error) {
	if len(name) > 64 || strings.IndexFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
	}) >= 0 || strings.Trim(name, "-") != name {
		return "", fmt.Errorf("%q is not a header name (letters, digits and inner dashes)", name)
	}
	c := textproto.CanonicalMIMEHeaderKey(name)
	switch {
	case notCountryHeaders[c], strings.HasPrefix(c, "Content-"), strings.HasPrefix(c, "X-Forwarded-"),
		strings.HasPrefix(c, "Sec-"), strings.HasPrefix(c, "If-"), strings.HasPrefix(c, "X-Auth-Request-"),
		strings.HasPrefix(c, "Cf-Access-"),
		strings.HasPrefix(c, "X-Tempeh-") && c != "X-Tempeh-Country":
		return "", fmt.Errorf("%s says something else to the upstream", c)
	}
	return c, nil
}

// CountryHeaders are the names network.country_header gives, for every
// host and each of network.hosts: what a client sends under them never
// reaches an upstream, on any host.
func (c *Config) CountryHeaders() []string { return c.countryHeaders }

// NetworkFor is what network says for host (normalized): its closest
// entry of network.hosts over the settings for all hosts.
func (c *Config) NetworkFor(host string) Network {
	o := c.Network.NetworkOptions
	for _, h := range c.networkHosts {
		if HostMatches([]string{h.host}, host) {
			if h.opts.GRPC != nil {
				o.GRPC = h.opts.GRPC
			}
			if h.opts.CountryHeader != nil {
				o.CountryHeader = h.opts.CountryHeader
			}
			if h.opts.TrueClientIP != nil {
				o.TrueClientIP = h.opts.TrueClientIP
			}
			if h.opts.PseudoIPv4 != nil {
				o.PseudoIPv4 = h.opts.PseudoIPv4
			}
			if h.opts.MethodOverride != nil {
				o.MethodOverride = h.opts.MethodOverride
			}
			break
		}
	}
	n := Network{GRPC: o.GRPC != nil && *o.GRPC, TrueClientIP: o.TrueClientIP != nil && *o.TrueClientIP, PseudoIPv4: "off", MethodOverride: "drop"}
	if o.CountryHeader != nil {
		n.CountryHeader = *o.CountryHeader
	}
	if o.PseudoIPv4 != nil {
		n.PseudoIPv4 = *o.PseudoIPv4
	}
	if o.MethodOverride != nil {
		n.MethodOverride = *o.MethodOverride
	}
	return n
}
