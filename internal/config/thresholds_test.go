package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

func loadText(t *testing.T, text string) (*Config, error) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return Load(f)
}

// thresholds.hosts gives hosts their own thresholds, the closest entry
// deciding, what it leaves out as thresholds says; the rules run with it.
func TestThresholdHosts(t *testing.T) {
	c, err := loadText(t, `thresholds:
  tarpit: 40
  block: 70
  hosts:
    Shop.Example.com: {challenge: 20, block: 60}
    "*.api.example.com": {block: 120}
`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Thresholds.Block != 70 || c.Thresholds.Tarpit != 40 {
		t.Errorf("thresholds %+v", c.Thresholds.Thresholds)
	}
	for host, want := range map[string]engine.Thresholds{
		"shop.example.com":   {Challenge: 20, Tarpit: 40, Block: 60},
		"v1.api.example.com": {Tarpit: 40, Block: 120},
		"blog.example.com":   {Tarpit: 40, Block: 70},
	} {
		if got := c.ThresholdsFor(host); got != want {
			t.Errorf("%s: %+v, want %+v", host, got, want)
		}
	}
	if h := c.ThresholdHosts(); len(h) != 2 || h[0].Pattern != "shop.example.com" {
		t.Errorf("hosts %+v", h)
	}
	rs, _ := c.BuildRules(nil, nil)
	if got := rs.For("shop.example.com"); got.Block != 60 {
		t.Errorf("the rules run with %+v", got)
	}

	for text, want := range map[string]string{
		"thresholds: {hosts: {\"shop example\": {block: 60}}}":                                "not a host name",
		"thresholds: {hosts: {shop.example.com: {block: 60}, SHOP.example.com: {block: 50}}}": "the same host",
		"thresholds: {hosts: {shop.example.com: {}}}":                                         "sets none",
		"thresholds: {hosts: {shop.example.com: {block: 0}}}":                                 "block must be > 0",
		"thresholds: {hosts: {shop.example.com: {challenge: 60}}}":                            "challenge must be below",
		"thresholds: {hosts: {shop.example.com: {challenge: 30, tarpit: 20}}}":                "challenge must be below",
	} {
		if _, err := loadText(t, text+"\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", text, err, want)
		}
	}
}
