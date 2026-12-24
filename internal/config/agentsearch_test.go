package config

import (
	"strings"
	"testing"
	"time"
)

func TestAgentSearchConfig(t *testing.T) {
	c, err := loadYAML(t, "agent_search:\n  hosts: [Docs.Example.com, docs.example.com, 192.0.2.7]\n  rate: 4\n")
	if err != nil {
		t.Fatal(err)
	}
	if h := c.AgentSearchHosts(); len(h) != 2 || h[0] != "docs.example.com" || h[1] != "192.0.2.7" {
		t.Fatalf("%v", h)
	}
	if c.AgentSearchEvery() != 250*time.Millisecond {
		t.Fatal(c.AgentSearchEvery())
	}
	for in, warned := range map[string]bool{
		"agent_search: {hosts: [docs.example.com]}":                                      true,
		"agent_search: {hosts: [docs.example.com], dir: /data/search}":                   false,
		"agent_search: {hosts: [docs.example.com]}\nstate: {bans_file: /data/bans.json}": false,
		"agent_search: {hosts: [docs.example.com]}\nfeatures: {agent_search: false}":     false,
		"agent_search: {rate: 4}":                                                        false,
	} {
		c, err := loadYAML(t, in+"\n")
		if err != nil {
			t.Fatal(err)
		}
		_, d := c.BuildRules(nil, nil)
		if got := strings.Contains(strings.Join(d.PolicyWarnings, "\n"), "agent_search.hosts"); got != warned {
			t.Errorf("%q: warned %v, want %v: %q", in, got, warned, d.PolicyWarnings)
		}
	}
	for _, bad := range []string{
		"agent_search: {hosts: [\"*.example.com\"]}",
		"agent_search: {hosts: [\"not a host\"]}",
		"agent_search: {max_pages: 1000000}",
		"agent_search: {depth: 50}",
		"agent_search: {rate: 100}",
		"agent_search: {every: 5m}",
	} {
		if _, err := loadYAML(t, bad+"\n"); err == nil {
			t.Errorf("taken: %s", bad)
		}
	}
}
