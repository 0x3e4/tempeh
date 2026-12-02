package config

import (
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
