// Package config loads tempeh's YAML configuration and builds the rule set
// it describes.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/sigma"
)

// Config is the whole configuration file.
type Config struct {
	Listen struct {
		HTTP  string `yaml:"http"`
		HTTPS string `yaml:"https"`
	} `yaml:"listen"`
	TLS struct {
		Cert       string `yaml:"cert"`
		Key        string `yaml:"key"`
		SelfSigned bool   `yaml:"self_signed"` // generate a certificate if none is configured (testing only)
	} `yaml:"tls"`
	Upstream string `yaml:"upstream"`
	Admin    struct {
		Listen    string `yaml:"listen"`
		TokenFile string `yaml:"token_file"`
		Token     string `yaml:"-"` // from TEMPEH_ADMIN_TOKEN or token_file
	} `yaml:"admin"`

	// TrustedProxies may set X-Forwarded-For and the JA4 header. Leave
	// empty when tempeh is the first hop.
	TrustedProxies []string `yaml:"trusted_proxies"`
	JA4Header      string   `yaml:"ja4_header"`

	// VerifyCrawlers checks search-engine claims with reverse DNS.
	VerifyCrawlers bool `yaml:"verify_crawlers"`

	Policies []string `yaml:"policies"`
	Sigma    struct {
		Paths         []string `yaml:"paths"`
		sigma.Options `yaml:",inline"`
	} `yaml:"sigma"`

	Thresholds engine.Thresholds `yaml:"thresholds"`
	Tarpit     struct {
		Delay         time.Duration `yaml:"delay"`
		MaxConcurrent int           `yaml:"max_concurrent"`
		Then          string        `yaml:"then"` // forward (default) or block
	} `yaml:"tarpit"`
	State struct {
		MaxClients      int           `yaml:"max_clients"`
		PenaltyHalfLife time.Duration `yaml:"penalty_half_life"`
		BansFile        string        `yaml:"bans_file"`
		// BlockPenalty is added to a client's reputation each time one of
		// its requests is blocked, so persistent attackers escalate.
		BlockPenalty float64 `yaml:"block_penalty"`
	} `yaml:"state"`
	Events events.Options `yaml:"events"`

	// FailOpen lets requests through if evaluation itself fails (a bug or
	// panic). Blocking everything on an internal error is usually worse.
	FailOpen bool `yaml:"fail_open"`

	trusted []netip.Prefix
}

// Default returns the built-in defaults; a config file overrides them.
func Default() *Config {
	c := &Config{}
	c.Listen.HTTP = ":8080"
	c.Upstream = "http://127.0.0.1:80"
	c.Admin.Listen = "127.0.0.1:9000"
	c.Policies = []string{"policies"}
	c.Sigma.Options = sigma.DefaultOptions()
	c.Thresholds = engine.Thresholds{Tarpit: 50, Block: 80}
	c.Tarpit.Delay = 10 * time.Second
	c.Tarpit.MaxConcurrent = 256
	c.State.MaxClients = 200_000
	c.State.PenaltyHalfLife = 10 * time.Minute
	c.State.BlockPenalty = 25
	c.Events = events.Options{Ring: 10000, MaxSizeMB: 100, SampleAllowed: 1,
		Redact: []string{"authorization", "proxy-authorization", "x-api-key", "x-auth-token"}}
	c.FailOpen = true
	c.VerifyCrawlers = true
	return c
}

// Load reads a config file (if path is non-empty) on top of the defaults
// and applies environment overrides.
func Load(path string) (*Config, error) {
	c := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true) // typos in keys are errors, not silently ignored
		if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if v := os.Getenv("TEMPEH_UPSTREAM"); v != "" {
		c.Upstream = v
	}
	if v := os.Getenv("TEMPEH_ADMIN_TOKEN"); v != "" {
		c.Admin.Token = v
	}
	for _, s := range c.TrustedProxies {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("trusted_proxies: %q: %w", s, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		c.trusted = append(c.trusted, p.Masked())
	}
	if c.Tarpit.Then != "" && c.Tarpit.Then != "forward" && c.Tarpit.Then != "block" {
		return nil, fmt.Errorf("tarpit.then must be forward or block, got %q", c.Tarpit.Then)
	}
	if c.Thresholds.Block <= 0 {
		return nil, errors.New("thresholds.block must be > 0")
	}
	return c, nil
}

// Trusted reports whether a direct peer may set forwarding headers.
func (c *Config) Trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range c.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Diagnostics lists problems found while loading rules.
type Diagnostics struct {
	PolicyErrors []error
	Sigma        *sigma.Report
	Policies     int
}

// OK reports whether every rule loaded.
func (d *Diagnostics) OK() bool {
	return len(d.PolicyErrors) == 0 && len(d.Sigma.Failed) == 0
}

// BuildRules compiles policies and Sigma rules into a rule set.
func (c *Config) BuildRules() (*engine.RuleSet, *Diagnostics) {
	d := &Diagnostics{}
	rules, errs := policy.LoadPaths(c.Policies)
	d.PolicyErrors = errs
	d.Policies = len(rules)

	files, ferrs := policy.Expand(c.Sigma.Paths)
	d.Sigma = sigma.Load(files, c.Sigma.Options)
	for _, e := range ferrs {
		d.Sigma.Failed = append(d.Sigma.Failed, sigma.Issue{Reason: e.Error()})
	}
	rules = append(rules, d.Sigma.Loaded...)
	return engine.NewRuleSet(rules, c.Thresholds), d
}
