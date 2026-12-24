package config

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// AgentSearchConfig says which hosts AI agents may search at
// /.well-known/search, and how tempeh crawls them for it.
type AgentSearchConfig struct {
	// Hosts are the names searched, each crawled: names, not *.domain
	// (a crawl starts at a name). Empty: none, the default.
	Hosts []string `yaml:"hosts"`
	// MaxPages bounds the pages of a host read (default 10000); Depth the
	// links followed from its start page or a sitemap (default 5).
	MaxPages int `yaml:"max_pages"`
	Depth    int `yaml:"depth"`
	// Rate is how many pages a second the crawl asks of the upstream
	// (default 2).
	Rate float64 `yaml:"rate"`
	// Every is how often each host is crawled again (default 24h).
	Every time.Duration `yaml:"every"`
	// Dir holds the indexes; default agent-search next to the bans.
	Dir string `yaml:"dir"`
}

func (c *Config) loadAgentSearch() error {
	a := &c.AgentSearch
	c.agentSearchHosts = nil
	seen := map[string]bool{}
	for _, h := range a.Hosts {
		n, ok := HostPattern(h)
		if !ok || strings.HasPrefix(n, "*.") {
			return fmt.Errorf("agent_search.hosts: %q is not a host name or an address (a crawl starts at a name, not *.domain)", h)
		}
		if !seen[n] {
			seen[n] = true
			c.agentSearchHosts = append(c.agentSearchHosts, n)
		}
	}
	switch {
	case a.MaxPages < 0 || a.MaxPages > 100_000:
		return fmt.Errorf("agent_search.max_pages %d: 1 to 100000", a.MaxPages)
	case a.Depth < 0 || a.Depth > 20:
		return fmt.Errorf("agent_search.depth %d: 1 to 20", a.Depth)
	case a.Rate < 0 || a.Rate > 50:
		return fmt.Errorf("agent_search.rate %g: up to 50 pages a second", a.Rate)
	case a.Every != 0 && a.Every < time.Hour:
		return fmt.Errorf("agent_search.every %s: an hour at least", a.Every)
	}
	return nil
}

// AgentSearchHosts are the hosts searched (agent_search.hosts), normalized.
func (c *Config) AgentSearchHosts() []string { return c.agentSearchHosts }

// AgentSearchDir is where the indexes are kept: agent_search.dir, or
// agent-search next to the bans; "" for none.
func (c *Config) AgentSearchDir() string {
	if c.AgentSearch.Dir != "" || c.State.BansFile == "" {
		return c.AgentSearch.Dir
	}
	return filepath.Join(filepath.Dir(c.State.BansFile), "agent-search")
}

// AgentSearchWarnings says when hosts are to be searched and there is
// nowhere to keep their indexes: the search is off then.
func (c *Config) AgentSearchWarnings() []string {
	if len(c.AgentSearchHosts()) == 0 || !c.Features.AgentSearchOn() || c.AgentSearchDir() != "" {
		return nil
	}
	return []string{"agent_search.hosts is set, but the search is off: tempeh has nowhere to keep the indexes (set agent_search.dir, or state.bans_file, next to which they go)"}
}

// AgentSearchEvery is how long a page waits for the next in a crawl.
func (c *Config) AgentSearchEvery() time.Duration {
	if c.AgentSearch.Rate <= 0 {
		return 0 // the default
	}
	return time.Duration(float64(time.Second) / c.AgentSearch.Rate)
}
