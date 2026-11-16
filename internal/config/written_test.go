package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

// The settings the dashboard writes into tempeh.yaml are checked as hand
// written ones are.
func TestWrittenSettings(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		p := filepath.Join(t.TempDir(), "tempeh.yaml")
		os.WriteFile(p, []byte(yaml), 0o640)
		return Load(p)
	}
	c, err := load("bots:\n  categories:\n    ai_crawler: challenge\nrule_modes:\n  sqlmap: shadow\n")
	if err != nil || c.Bots.Categories["ai_crawler"] != "challenge" || c.RuleModes["sqlmap"] != engine.ModeShadow || c.WriteConfig != "auto" {
		t.Fatalf("%v %+v %v %q", err, c.Bots.Categories, c.RuleModes, c.WriteConfig)
	}
	for yaml, want := range map[string]string{
		"write_config: sometimes\n":                     "write_config",
		"bots:\n  categories:\n    robots: block\n":     "not a category",
		"bots:\n  categories:\n    ai_crawler: maybe\n": "is not one of",
		"rule_modes:\n  sqlmap: loud\n":                 "enforce, shadow or off",
	} {
		if _, err := load(yaml); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", yaml, err, want)
		}
	}
}
