package rulesource

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

func write(t *testing.T, dir, name, text string) string {
	t.Helper()
	f := filepath.Join(dir, name)
	if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func hubPack(t *testing.T, packs []Pack, name string) string {
	t.Helper()
	for _, p := range packs {
		if p.Name == name {
			return p.YAML
		}
	}
	t.Fatalf("no pack %s in %+v", name, packs)
	return ""
}

// Each policy file is a pack, the rules added on the dashboard are one
// together, and the files of the image are left out.
func TestHubPacks(t *testing.T) {
	files := []engine.RuleFile{
		{Path: "default.yaml", Text: "rules:\n  - {id: tempehs, when: 'true'}\n"},
		{Path: "a/Shop Rules.yaml", Text: "# ours\nrules:\n\n  # Why it is there.\n  - id: cart\n    title: Cart  # said shortly\n    when: >\n      req.path == \"/cart\"\n      && req.method == \"POST\"\n    action: block\n\n  - {id: flow, when: 'true', action: block, mode: shadow}\n"},
		{Added: true, Path: "one.yml", Text: "rules:\n- id: one\n  when: req.path == \"/1\"\n  action: block\n"},
		{Added: true, Path: "two.yml", Text: "rules:\n  - id: two\n    when: req.path == \"/2\"\n    mode: enforce   # for now\n"},
	}
	packs, err := HubPacks(files, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(packs) != 2 || packs[0].Name != AddedPack || packs[1].Name != "shop-rules" {
		t.Fatalf("packs: %+v", packs)
	}
	if y := hubPack(t, packs, "shop-rules"); !strings.Contains(y, "# said shortly") || PackRules(packs[1]) != 2 {
		t.Errorf("as written, comments and all:\n%s", y)
	}

	// The modes are those the rules run in here.
	modes := map[string]engine.Mode{"cart": engine.ModeShadow, "flow": engine.ModeEnforce, "one": engine.ModeOff, "two": engine.ModeOff}
	packs, err = HubPacks(files, func(id string) engine.Mode { return modes[id] })
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range packs {
		list, err := entries(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range list {
			got := e.spec.Mode
			if got == "" {
				got = "enforce"
			}
			if e.hash == "" || got != string(modes[e.ID]) {
				t.Errorf("%s: mode %q, want %s:\n%s", e.ID, e.spec.Mode, modes[e.ID], e.YAML)
			}
		}
	}
	for text, name := range map[string]string{"# said shortly": "shop-rules", "# for now": AddedPack, "&& req.method": "shop-rules"} {
		if y := hubPack(t, packs, name); !strings.Contains(y, text) {
			t.Errorf("%q is lost:\n%s", text, y)
		}
	}

	// The same files make the same packs, or every look would be a release.
	again, _ := HubPacks(files, func(id string) engine.Mode { return modes[id] })
	if !slices.Equal(packs, again) {
		t.Error("made twice, they differ")
	}

	// What does not read here, or would not on a node, is no pack left out;
	// nor is a rule that is not loaded passed on as its file has it.
	for name, text := range map[string]string{
		"broken.yaml": "rules: [",
		"anchor.yaml": "common: &c {action: block}\nrules:\n  - id: a\n    <<: *c\n    when: 'true'\n",
		"new.yaml":    "rules:\n  - {id: new, when: 'true', action: block}\n",
	} {
		f := append(slices.Clone(files), engine.RuleFile{Path: name, Text: text})
		if _, err := HubPacks(f, func(id string) engine.Mode {
			if id == "a" {
				return engine.ModeEnforce
			}
			return modes[id]
		}); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The files of the image are named in the program: a pack added to policies/
// has to be named there too, or every hub would share it.
func TestOwnPacksAreTheImages(t *testing.T) {
	files, err := filepath.Glob("../../policies/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		if !IsOwnPack(packOf(f)) {
			t.Errorf("%s is not in ownPacks", f)
		}
	}
}

func TestNextHub(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	h := Hub{Host: "rules.example.com", Name: "home"}
	one := pack("one", rule("a", "'true'", block))
	two := pack("two", rule("b", "'true'", block))
	first, err := NextHub(nil, h, []Pack{one, two}, "1", now)
	if err != nil || first.Sequence != now.Unix() || len(first.Packs) != 2 || first.Name != "home" || len(first.Known) != 0 {
		t.Fatalf("first: %+v, %v", first, err)
	}
	if same, err := NextHub(first, h, []Pack{one, two}, "2", now.Add(time.Hour)); err != nil || same != first {
		t.Errorf("nothing changed: %+v, %v", same, err)
	}
	h.Packs = []string{"one"}
	next, err := NextHub(first, h, []Pack{one, two}, "1", now.Add(-time.Hour)) // the clock went back
	if err != nil || next.Sequence != first.Sequence+1 || len(next.Packs) != 1 {
		t.Errorf("fewer packs: %+v, %v", next, err)
	}
	// What was lost counts on from what the nodes saw.
	if again, err := NextHub(nil, h, []Pack{one}, "1", now.Add(time.Minute)); err != nil || again.Sequence <= next.Sequence {
		t.Errorf("after a loss: %+v, %v", again, err)
	}
	// A pack that is named and not here is no pack without rules.
	if _, err := NextHub(first, h, []Pack{two}, "1", now); err == nil || !strings.Contains(err.Error(), "names one") {
		t.Errorf("a file moved away: %v", err)
	}
	// With nothing (left) to share a node hears that.
	h.Packs = nil
	empty, err := NextHub(first, h, nil, "1", now)
	if err != nil || len(empty.Packs) != 1 || PackRules(empty.Packs[0]) != 0 {
		t.Fatalf("empty: %+v, %v", empty, err)
	}
	k := key(t)
	data, err := Sign(empty, k)
	if err != nil {
		t.Fatal(err)
	}
	rel, text2, err := Open(data, []string{text(k)})
	if err != nil {
		t.Fatal(err)
	}
	src := source(t, k, nil)
	_, was := release(1, one)
	r1, _ := ParseRelease(was)
	st, _ := Plan(nil, src, r1, was, nil, nil)
	st, d := Plan(st, src, rel, text2, map[string]Running{"team.a": {Mode: engine.ModeShadow}}, nil)
	if len(st.Rules) != 0 || !slices.Equal(d.Removed, []string{"team.a"}) {
		t.Errorf("a node after it: %+v, %+v", st.Rules, d)
	}
}

func TestHubConfig(t *testing.T) {
	for _, h := range []Hub{
		{Host: "Rules.Example.com "},
		{Host: "rules.example.com:8443", Name: "home", Packs: []string{"shop", AddedPack}},
		{Host: "10.0.0.5"},
		{},
	} {
		if err := h.Resolve(); err != nil {
			t.Errorf("%+v: %v", h, err)
		}
		if h.On() && h.Name == "" || h.Host != strings.ToLower(strings.TrimSpace(h.Host)) {
			t.Errorf("%+v", h)
		}
	}
	for want, h := range map[string]Hub{
		"host is missing":      {Name: "home"},
		"a host name":          {Host: "https://rules.example.com"},
		"a host name, ":        {Host: "rules.example.com/x"},
		"a host name, such":    {Host: "a b"},
		"loopback":             {Host: "127.0.0.1"},
		"lowercase":            {Host: "rules.example.com", Name: "My Hub"},
		"a preset's name":      {Host: "rules.example.com", Name: "tempeh"},
		"not the name of":      {Host: "rules.example.com", Packs: []string{"A pack"}},
		"every tempeh has":     {Host: "rules.example.com", Packs: []string{"exploits"}},
		"url: not an address":  {Host: "rules.example.com:999999"},
		"rule_hub: a host nam": {Host: "-x"},
	} {
		err := h.Resolve()
		if err == nil {
			t.Errorf("%s: %+v passes", want, h)
		} else if !strings.Contains(err.Error(), strings.TrimPrefix(want, "rule_hub: ")) && want != "url: not an address" {
			t.Errorf("%s: %v", want, err)
		}
	}
}

func TestJoinCode(t *testing.T) {
	j := Join{Name: "home", URL: "https://rules.example.com" + HubPath, Key: "ed25519:x", Token: "tempehnode_01234567_" + strings.Repeat("a", 43)}
	code := j.Code()
	if got, err := ParseJoin(code); err != nil || got != j {
		t.Fatalf("%+v, %v", got, err)
	}
	// As a chat or a terminal broke it.
	if got, err := ParseJoin(" " + code[:40] + "\n  " + code[40:90] + "\r\n" + code[90:] + "\n"); err != nil || got != j {
		t.Errorf("broken into lines: %+v, %v", got, err)
	}
	bad := j
	bad.Token = "x y\r\nHost: elsewhere"
	for _, s := range []string{"", "tempeh-join-1.", "tempeh-join-2." + code[14:], code[:60], "tempeh-join-1.e30", bad.Code(), "tempeh-join-1." + strings.Repeat("A", 5000)} {
		if got, err := ParseJoin(s); err != ErrJoin || got != (Join{}) {
			t.Errorf("%.40q: %+v, %v", s, got, err)
		}
	}
}

// A token goes to the address it was given for, and nowhere else.
func TestBearer(t *testing.T) {
	k := key(t)
	src := source(t, k, nil)
	secrets := map[string]string{"rule_sources.token.team": src.URL + " the-token-of-this-node"}
	if tok, err := src.Bearer(secrets); err != nil || tok != "the-token-of-this-node" {
		t.Errorf("%q, %v", tok, err)
	}
	moved := source(t, k, func(s *Source) { s.URL = "https://elsewhere.example.com/release.json" })
	if tok, err := moved.Bearer(secrets); err != nil || tok != "" {
		t.Errorf("another address gets it: %q, %v", tok, err)
	}
	dir := t.TempDir()
	f := source(t, k, func(s *Source) { s.TokenFile = write(t, dir, "token", "a-token-in-a-file-1\n") })
	if tok, err := f.Bearer(secrets); err != nil || tok != "a-token-in-a-file-1" {
		t.Errorf("a file: %q, %v", tok, err)
	}
	for _, text := range []string{"", "short", "two lines-of-a-file\nand more of it"} {
		write(t, dir, "token", text)
		if tok, err := f.Bearer(nil); err == nil || tok != "" {
			t.Errorf("%q: %q", text, tok)
		}
	}
}
