package config

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/rulesource"
)

func sourceKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return rulesource.KeyText(pub)
}

func loadIn(t *testing.T, dir, text string) (*Config, error) {
	t.Helper()
	f := filepath.Join(dir, "tempeh.yaml")
	if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return Load(f)
}

func TestRuleSourcesInTheFile(t *testing.T) {
	dir := t.TempDir()
	key := sourceKey(t)
	team := "{name: team, url: https://rules.example.com/r.json, key: '" + key + "'}"
	bans := "state: {bans_file: " + filepath.ToSlash(filepath.Join(dir, "data", "bans.json")) + "}\n"

	// Off unless a source is named.
	c, err := loadIn(t, dir, bans)
	if err != nil || len(c.RuleSources.Sources) != 0 || len(c.RuleSourceFiles()) != 0 {
		t.Fatalf("by default: %+v, %v", c, err)
	}
	c, err = loadIn(t, dir, bans+"rule_sources:\n  sources:\n    - preset: tempeh\n    - "+team+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.RuleSources.Every != 6*time.Hour || c.RuleSourcesDir() != filepath.Join(dir, "data", "rule-sources") {
		t.Errorf("defaults: %v, %s", c.RuleSources.Every, c.RuleSourcesDir())
	}
	if s := c.RuleSources.Sources; s[0].Name != "tempeh" || s[0].URL == "" || s[1].Trust != rulesource.TrustReview || s[1].ID("x") != "team.x" {
		t.Errorf("sources: %+v", s)
	}
	for name, text := range map[string]string{
		"listed twice":  "rule_sources: {sources: [{preset: tempeh}, {preset: tempeh}]}",
		"at least 10m":  "rule_sources: {every: 1m, sources: [{preset: tempeh}]}",
		"field nope":    "rule_sources: {sources: [{preset: tempeh, nope: 1}]}",
		"only https":    "rule_sources: {sources: [{name: a, url: 'http://rules.example.com/', key: '" + key + "'}]}",
		"rule_sources:": "rule_sources: {sources: [{name: a, url: 'https://rules.example.com/', key: x}]}",
	} {
		if _, err := loadIn(t, dir, bans+text+"\n"); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := loadIn(t, dir, bans+"rule_sources: {every: 0s, sources: [{preset: tempeh}]}\n"); err != nil {
		t.Error("only when asked:", err)
	}
}

// What a source brought runs beside the policy files; a file's rule wins
// over a source's of the same id, and a mode set for a rule holds for it,
// but not for a version that waits.
func TestBuildRulesWithASource(t *testing.T) {
	dir := t.TempDir()
	key := sourceKey(t)
	own := filepath.ToSlash(filepath.Join(dir, "own.yaml"))
	os.WriteFile(own, []byte("rules:\n  - {id: team.mine, title: Mine, when: 'req.path == \"/mine\"', action: block}\n"), 0o644)
	c, err := loadIn(t, dir, `
policies: [`+own+`]
state: {bans_file: `+filepath.ToSlash(filepath.Join(dir, "bans.json"))+`}
rule_exceptions: {team.a: [{when: 'req.method == "PUT"'}]}
rule_modes: {team.a: enforce, team.b: "off", team.a@next: enforce}
rule_sources:
  sources: [{name: team, url: https://rules.example.com/, key: '`+key+`'}]
`)
	if err != nil {
		t.Fatal(err)
	}
	src := c.RuleSources.Sources[0]
	rel := func(seq int64, path string) (*rulesource.Release, string) {
		text := "rules:\n"
		for _, id := range []string{"a", "b", "c", "mine"} {
			text += "  - {id: " + id + ", title: T, when: 'req.path == \"" + path + "\"', action: block}\n"
		}
		r := rulesource.NewRelease("team", "", []rulesource.Pack{{Name: "p", YAML: text}}, nil, nil, time.Now())
		r.Sequence = seq
		b, _ := json.Marshal(r)
		return r, string(b)
	}
	put := func(st *rulesource.State) map[string]*engine.Meta {
		b, err := st.Encode()
		if err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(c.RuleSourcesDir(), 0o755)
		if err := os.WriteFile(c.RuleSourceFiles()[0], b, 0o644); err != nil {
			t.Fatal(err)
		}
		rs, d := c.BuildRules(nil, nil)
		if len(d.PolicyErrors) != 0 {
			t.Fatal(d.PolicyErrors)
		}
		for _, s := range rs.Stats() {
			if want := map[string]int{"team.a": 1, "team.a@next": 1}[s.ID]; len(s.Exceptions) != want {
				t.Errorf("%s: %d exceptions, want %d", s.ID, len(s.Exceptions), want)
			}
		}
		out := map[string]*engine.Meta{}
		for _, r := range rs.Rules {
			if out[r.Meta().ID] != nil {
				t.Errorf("%s runs twice", r.Meta().ID)
			}
			out[r.Meta().ID] = r.Meta()
		}
		return out
	}
	r1, t1 := rel(1, "/1")
	st, _ := rulesource.Plan(nil, src, r1, t1, nil, nil)
	got := put(st)
	if got["team.a"].Mode != engine.ModeEnforce || got["team.b"].Mode != engine.ModeOff || got["team.c"].Mode != engine.ModeShadow {
		t.Errorf("modes: %v %v %v", got["team.a"].Mode, got["team.b"].Mode, got["team.c"].Mode)
	}
	if got["team.mine"].Title != "Mine" || got["team.mine"].Origin != "" || got["team.a"].Origin != "team" {
		t.Errorf("own: %+v", got["team.mine"])
	}
	r2, t2 := rel(2, "/2")
	st, _ = rulesource.Plan(st, src, r2, t2, map[string]rulesource.Running{"team.a": {Mode: engine.ModeEnforce}}, nil)
	got = put(st)
	if n := got["team.a@next"]; n == nil || n.Mode != engine.ModeShadow {
		t.Errorf("a version that waits: %+v", n)
	}

	// A state that does not read is said, and the files' rules still run.
	os.WriteFile(c.RuleSourceFiles()[0], []byte("{"), 0o644)
	rs, d := c.BuildRules(nil, nil)
	if len(rs.Rules) != 1 || len(d.PolicyErrors) != 1 {
		t.Errorf("a broken state: %d rules, %v", len(rs.Rules), d.PolicyErrors)
	}
}
