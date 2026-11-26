package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/sigma"
)

// Regression: the SigmaHQ rules the image brought (its sigmahq directory,
// taken from the unsigned archive at build time) run in shadow until a sync
// brings them; tempeh's and the operator's own rules keep their mode, and a
// mode the operator set wins.
func TestImageSigmaHQRulesStartInShadow(t *testing.T) {
	dir := t.TempDir()
	rule := func(id string) string {
		return "title: " + id + "\nid: " + id + "\nstatus: test\nlevel: critical\nlogsource:\n  category: webserver\n" +
			"detection:\n  sel:\n    cs-method: GET\n  condition: sel\n"
	}
	for path, id := range map[string]string{
		"sigmahq/rules/web/everyone.yml": "everyone",
		"sigmahq/rules/web/chosen.yml":   "chosen",
		"local/own.yml":                  "own",
	} {
		f := filepath.Join(dir, filepath.FromSlash(path))
		os.MkdirAll(filepath.Dir(f), 0o755)
		if err := os.WriteFile(f, []byte(rule(id)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Default()
	cfg.Policies = nil
	cfg.Sigma.Paths = []string{dir}
	cfg.Sigma.Overrides = map[string]sigma.Override{"chosen": {Mode: "enforce"}}
	rs, _ := cfg.BuildRules(nil, nil)
	modes := map[string]engine.Mode{}
	for _, r := range rs.Rules {
		modes[r.Meta().ID] = r.Meta().Mode
	}
	if modes["everyone"] != engine.ModeShadow {
		t.Errorf("an image SigmaHQ rule enforces before any review: %s", modes["everyone"])
	}
	if modes["chosen"] != engine.ModeEnforce || modes["own"] != engine.ModeEnforce {
		t.Errorf("an override or a local rule lost its mode: %v", modes)
	}
	if rs, _ := cfg.BuildRules(map[string]engine.Mode{"everyone": engine.ModeEnforce}, nil); rs != nil {
		for _, r := range rs.Rules {
			if r.Meta().ID == "everyone" && r.Meta().Mode != engine.ModeEnforce {
				t.Error("a mode set at runtime does not enforce it")
			}
		}
	}
}
