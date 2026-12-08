package config

import (
	"fmt"
	"sort"
	"strings"
)

// NetworkConfig is how requests travel from the client through tempeh to
// the upstream, for what needs more than plain HTTP (docs "Network").
// Applied on reload.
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
}

// Network is what network says for one host.
type Network struct {
	GRPC bool
}

// networkHost is a host's own options, by its normalized pattern.
type networkHost struct {
	host string
	opts NetworkOptions
}

func (c *Config) loadNetwork() error {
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
		c.networkHosts = append(c.networkHosts, networkHost{n, o})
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

// NetworkFor is what network says for host (normalized): its closest
// entry of network.hosts over the settings for all hosts.
func (c *Config) NetworkFor(host string) Network {
	o := c.Network.NetworkOptions
	for _, h := range c.networkHosts {
		if HostMatches([]string{h.host}, host) {
			if h.opts.GRPC != nil {
				o.GRPC = h.opts.GRPC
			}
			break
		}
	}
	return Network{GRPC: o.GRPC != nil && *o.GRPC}
}
