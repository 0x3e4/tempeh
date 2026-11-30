package config

import (
	"fmt"

	"github.com/0x3e4/tempeh/internal/engine"
)

// ThresholdsConfig is thresholds in tempeh.yaml: the thresholds every
// host is decided by, and hosts that have their own.
//
//	thresholds:
//	  tarpit: 50
//	  block: 80
//	  hosts:
//	    shop.example.com: {challenge: 30, block: 60}
//	    "*.api.example.com": {block: 120}
//
// A host's entry sets any of the three; the rest are thresholds'. The
// closest entry decides: an exact name before a *.domain, the longest
// *.domain before a shorter one.
type ThresholdsConfig struct {
	engine.Thresholds `yaml:",inline"`
	Hosts             map[string]engine.HostThresholds `yaml:"hosts,omitempty" json:"hosts,omitempty"`
}

// maxHostThresholds bounds thresholds.hosts.
const maxHostThresholds = 1000

// loadThresholdHosts checks thresholds.hosts: each a host name, an
// address or *.domain, set once; the thresholds it makes valid as
// thresholds must be.
func (c *Config) loadThresholdHosts() error {
	c.thresholdHosts = nil
	if len(c.Thresholds.Hosts) > maxHostThresholds {
		return fmt.Errorf("thresholds.hosts: at most %d hosts", maxHostThresholds)
	}
	seen := map[string]string{}
	for h, o := range c.Thresholds.Hosts {
		n, ok := HostPattern(h)
		if !ok {
			return fmt.Errorf("thresholds.hosts: %q is not a host name, an address or *.domain", h)
		}
		if other, dup := seen[n]; dup {
			return fmt.Errorf("thresholds.hosts: %q and %q are the same host", other, h)
		}
		seen[n] = h
		if o.Challenge == nil && o.Tarpit == nil && o.Block == nil {
			return fmt.Errorf("thresholds.hosts[%s]: sets none of challenge, tarpit and block", h)
		}
		if why := o.Over(c.Thresholds.Thresholds).Valid(); why != "" {
			return fmt.Errorf("thresholds.hosts[%s]: %s (with what thresholds sets)", h, why)
		}
		c.thresholdHosts = append(c.thresholdHosts, engine.HostRule{Pattern: n, HostThresholds: o})
	}
	engine.SortHostRules(c.thresholdHosts)
	return nil
}

// ThresholdHosts are thresholds.hosts, normalized, the closest first.
func (c *Config) ThresholdHosts() []engine.HostRule { return c.thresholdHosts }

// ThresholdsFor are the thresholds a request to host is decided by.
func (c *Config) ThresholdsFor(host string) engine.Thresholds {
	return engine.ThresholdsFor(c.Thresholds.Thresholds, c.thresholdHosts, host)
}
