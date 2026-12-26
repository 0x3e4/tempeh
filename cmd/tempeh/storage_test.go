package main

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/0x3e4/tempeh/internal/config"
)

func TestStorage(t *testing.T) {
	cfg := config.Default()
	cfg.State.BansFile = "/data/bans.json"
	cfg.State.RuleModesFile = "/data/rule-modes.json"
	var shared atomic.Bool
	got := map[string]string{}
	for _, s := range storage(cfg, nil, &shared)() {
		got[s.What] = s.Where + " " + s.Detail
	}
	for what, want := range map[string]string{
		"Bans, rule modes and rule exceptions":                                  "file /data/bans.json, /data/rule-modes.json, /data/rule_exceptions.json",
		"Hosts, routes, bot rules, bypasses, servers drained or in maintenance": "file /data/hosts.json",
		"API tokens (their hashes)":                                             "file /data/tokens.json",
		"Client counters and reputation":                                        "memory",
		"Correlation counts":                                                    "memory",
	} {
		if !strings.HasPrefix(got[what], want) {
			t.Errorf("%s: %q, want %q...", what, got[what], want)
		}
	}
	// Without a data directory, what is set at runtime lives in memory.
	cfg.State.BansFile, cfg.State.RuleModesFile = "", ""
	for _, s := range storage(cfg, nil, &shared)() {
		if s.What == "API tokens (their hashes)" && (s.Where != "memory" || s.Note == "") {
			t.Errorf("no data directory: %+v", s)
		}
	}
}
