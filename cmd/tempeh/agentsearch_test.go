package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/0x3e4/tempeh/internal/agentsearch"
	"github.com/0x3e4/tempeh/internal/config"
)

// features.agent_search off: no host is searched nor crawled, and on
// again (a reload) the hosts of agent_search.hosts are back.
func TestSearchTurnedOff(t *testing.T) {
	dir := t.TempDir()
	load := func(features string) *config.Config {
		t.Helper()
		f := filepath.Join(dir, "tempeh.yaml")
		os.WriteFile(f, []byte("agent_search:\n  hosts: [shop.example.com]\n  dir: "+filepath.Join(dir, "search")+"\n"+features), 0o644)
		cfg, err := config.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	s := &agentsearch.Service{Dir: filepath.Join(dir, "search")}
	configureSearch(s, load("features: {agent_search: false}\n"))
	if s.Serves("shop.example.com") || s.CrawlNow("shop.example.com") || len(s.Statuses()) != 0 {
		t.Errorf("off: serves %v, %+v", s.Serves("shop.example.com"), s.Statuses())
	}
	configureSearch(s, load(""))
	if !s.Serves("shop.example.com") {
		t.Error("on again: not served")
	}
}
