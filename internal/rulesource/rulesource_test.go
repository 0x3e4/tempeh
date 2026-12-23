package rulesource

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

func key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func text(k ed25519.PrivateKey) string { return KeyText(k.Public().(ed25519.PublicKey)) }

// source is a source of someone else, resolved.
func source(t *testing.T, k ed25519.PrivateKey, change func(*Source)) Source {
	t.Helper()
	s := Source{Name: "team", URL: "https://rules.example.com/release.json", Key: text(k)}
	if change != nil {
		change(&s)
	}
	if err := s.Resolve(); err != nil {
		t.Fatal(err)
	}
	return s
}

func rule(id, when, more string) string {
	return "  - id: " + id + "\n    title: The rule " + id + "\n    when: " + when + "\n" + more
}

func pack(name string, rules ...string) Pack {
	return Pack{Name: name, YAML: "# A pack.\nrules:\n" + strings.Join(rules, "")}
}

const block = "    action: block\n"

func release(seq int64, packs ...Pack) (*Release, string) {
	r := NewRelease("team", "0.49.0", packs, nil, nil, time.Unix(1_800_000_000, 0))
	r.Sequence = seq
	b, _ := json.Marshal(r)
	return r, string(b)
}

func enforced(ids ...string) map[string]Running {
	m := map[string]Running{}
	for _, id := range ids {
		m[id] = Running{Mode: engine.ModeEnforce}
	}
	return m
}

func (st *State) rule(id string) *Rule {
	for i := range st.Rules {
		if st.Rules[i].ID == id {
			return &st.Rules[i]
		}
	}
	return nil
}

func TestOpenTakesOnlyWhatTheKeySigned(t *testing.T) {
	k, other := key(t), key(t)
	rel, _ := release(1, pack("a", rule("x", `req.path == "/x"`, block)))
	data, err := Sign(rel, k)
	if err != nil {
		t.Fatal(err)
	}
	got, txt, err := Open(data, []string{text(k)})
	if err != nil || got.Sequence != 1 || got.Packs[0].Name != "a" || txt == "" {
		t.Fatalf("own key: %+v, %v", got, err)
	}
	if _, _, err := Open(data, []string{text(other)}); err == nil {
		t.Error("another key's signature was taken")
	}
	if _, _, err := Open(data, nil); err == nil {
		t.Error("no key took it")
	}
	// A change of one byte, and another key's name on the signature.
	if _, _, err := Open([]byte(strings.Replace(string(data), "/x", "/y", 1)), []string{text(k)}); err == nil {
		t.Error("a changed release was taken")
	}
	if _, _, err := Open([]byte(strings.ReplaceAll(string(data), text(k), text(other))), []string{text(other)}); err == nil {
		t.Error("a signature under another key's name was taken")
	}
	// The signature is over the format too: the release alone, signed for
	// something else, is not one.
	var f File
	json.Unmarshal(data, &f)
	f.Format = "tempeh-rules/2"
	b, _ := json.Marshal(f)
	if _, _, err := Open(b, []string{text(k)}); err == nil || !strings.Contains(err.Error(), "format") {
		t.Errorf("another format: %v", err)
	}
	// Two keys: either is enough.
	data, _ = Sign(rel, k, other)
	for _, x := range []ed25519.PrivateKey{k, other} {
		if _, _, err := Open(data, []string{text(x)}); err != nil {
			t.Error(err)
		}
	}
	// Formatted again on the way, it is the same release.
	json.Unmarshal(data, &f)
	b, _ = json.Marshal(f)
	if _, _, err := Open(b, []string{text(k)}); err != nil {
		t.Error("formatted again:", err)
	}
}

func TestSourcesRefused(t *testing.T) {
	k := text(key(t))
	for name, s := range map[string]Source{
		"http":           {Name: "a", URL: "http://rules.example.com/r.json", Key: k},
		"no host":        {Name: "a", URL: "https:///r.json", Key: k},
		"password":       {Name: "a", URL: "https://u:p@rules.example.com/r.json", Key: k},
		"query":          {Name: "a", URL: "https://rules.example.com/r.json?token=x", Key: k},
		"loopback":       {Name: "a", URL: "https://127.0.0.1/r.json", Key: k},
		"metadata":       {Name: "a", URL: "https://169.254.169.254/r.json", Key: k},
		"no key":         {Name: "a", URL: "https://rules.example.com/r.json"},
		"short key":      {Name: "a", URL: "https://rules.example.com/r.json", Key: "ed25519:AAAA"},
		"name":           {Name: "../a", URL: "https://rules.example.com/r.json", Key: k},
		"a preset's":     {Name: "tempeh", URL: "https://rules.example.com/r.json", Key: k},
		"trust":          {Name: "a", URL: "https://rules.example.com/r.json", Key: k, Trust: "yes"},
		"pack":           {Name: "a", URL: "https://rules.example.com/r.json", Key: k, Packs: []string{"../x"}},
		"unknown preset": {Preset: "nope"},
		"preset's url":   {Preset: "tempeh", URL: "https://rules.example.com/r.json"},
		"preset's key":   {Preset: "tempeh", Key: k},
	} {
		if err := s.Resolve(); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	s := Source{Preset: "tempeh"}
	for range 2 { // resolved again, it stays what it is
		if err := s.Resolve(); err != nil || s.Name != "tempeh" || s.Trust != TrustReview {
			t.Fatalf("%+v, %v", s, err)
		}
	}
}

func TestOlderReleasesRefused(t *testing.T) {
	src := source(t, key(t), nil)
	r2, t2 := release(2, pack("a", rule("x", `req.path == "/x"`, block)))
	st, _ := Plan(nil, src, r2, t2, nil, nil)
	r1, t1 := release(1, pack("a", rule("x", `req.path == "/old"`, block)))
	if err := Accepts(st, src, r1, t1); err == nil {
		t.Error("an older release was taken")
	}
	other, to := release(2, pack("a", rule("x", `req.path == "/other"`, block)))
	if err := Accepts(st, src, other, to); err == nil {
		t.Error("another release under the same number was taken")
	}
	if err := Accepts(st, src, r2, t2); err != nil {
		t.Error("the same release:", err)
	}
	// With another key the count starts anew.
	if err := Accepts(st, source(t, key(t), nil), r1, t1); err != nil {
		t.Error("another key:", err)
	}
	preset := Source{Preset: "tempeh"}
	preset.Resolve()
	if err := Accepts(nil, preset, r2, t2); err == nil {
		t.Error("the preset took another publisher's release")
	}
}

func TestNewRulesStartInShadow(t *testing.T) {
	k := key(t)
	rel, txt := release(1, pack("a", rule("x", `req.path == "/x"`, block)))
	st, d := Plan(nil, source(t, k, nil), rel, txt, nil, nil)
	if r := st.rule("x"); r == nil || r.Base != engine.ModeShadow || !slices.Equal(d.New, []string{"team.x"}) {
		t.Fatalf("review: %+v, %+v", st.Rules, d)
	}
	// Planned again, nothing moves and nothing is told.
	again, d := Plan(st, source(t, k, nil), rel, txt, map[string]Running{"team.x": {Mode: engine.ModeShadow}}, nil)
	if again.rule("x").Base != engine.ModeShadow || d.Any() {
		t.Fatalf("again: %+v, %+v", again.Rules, d)
	}
	st, _ = Plan(nil, source(t, k, func(s *Source) { s.Trust = TrustFull }), rel, txt, nil, nil)
	if st.rule("x").Base != "" {
		t.Fatalf("full: %+v", st.Rules)
	}
}

func TestChangesToEnforcedRulesWait(t *testing.T) {
	src := source(t, key(t), nil)
	r1, t1 := release(1, pack("a", rule("on", `req.path == "/1"`, block), rule("off", `req.path == "/1"`, block),
		rule("dark", `req.path == "/1"`, block), rule("gone", `req.path == "/1"`, block), rule("idle", `req.path == "/1"`, block)))
	st, _ := Plan(nil, src, r1, t1, nil, nil)
	running := map[string]Running{"team.on": {Mode: engine.ModeEnforce}, "team.off": {Mode: engine.ModeOff},
		"team.dark": {Mode: engine.ModeShadow}, "team.gone": {Mode: engine.ModeEnforce}, "team.idle": {Mode: engine.ModeShadow}}
	r2, t2 := release(2, pack("a", rule("on", `req.path == "/2"`, block), rule("off", `req.path == "/2"`, block), rule("dark", `req.path == "/2"`, block)))
	st, d := Plan(st, src, r2, t2, running, nil)

	if r := st.rule("on"); !strings.Contains(r.YAML, `"/1"`) {
		t.Errorf("the enforced rule changed: %s", r.YAML)
	}
	if r := st.rule("dark"); !strings.Contains(r.YAML, `"/2"`) || r.Base != engine.ModeShadow {
		t.Errorf("the shadow rule: %+v", r)
	}
	if r := st.rule("off"); !strings.Contains(r.YAML, `"/2"`) || r.Base != engine.ModeOff {
		t.Errorf("the rule turned off: %+v", r)
	}
	if st.rule("gone") == nil || st.rule("idle") != nil {
		t.Errorf("removed: %+v", st.Rules)
	}
	if !slices.Equal(d.Waiting, []string{"team.gone", "team.on"}) || !slices.Equal(d.Removed, []string{"team.idle"}) ||
		!slices.Equal(d.Updated, []string{"team.dark", "team.off"}) || len(d.New) != 0 {
		t.Errorf("told: %+v", d)
	}

	// What runs: both versions, the new one in shadow.
	rules, errs := st.Load(src, "f", func(string) bool { return false })
	modes := map[string]engine.Mode{}
	for _, r := range rules {
		modes[r.Meta().ID] = r.Meta().Mode
		if r.Meta().Origin != "team" {
			t.Errorf("%s: origin %q", r.Meta().ID, r.Meta().Origin)
		}
	}
	if len(errs) != 0 || modes["team.on@next"] != engine.ModeShadow || modes["team.gone"] == "" {
		t.Fatalf("%v, %v", modes, errs)
	}
	if _, there := modes["team.gone@next"]; there {
		t.Error("a removal has no new version")
	}

	// Taken with an old hash: no. With its own: yes, and only once.
	i := slices.IndexFunc(st.Changes, func(c Change) bool { return c.ID == "on" })
	hash := st.Changes[i].Hash
	if _, err := st.Decide("on", "nope", true); err != ErrChanged {
		t.Errorf("another hash: %v", err)
	}
	took, err := st.Decide("on", hash, true)
	if err != nil || !strings.Contains(took.rule("on").YAML, `"/2"`) || took.rule("on").Base != "" || len(took.Changes) != 1 {
		t.Fatalf("taken: %+v, %v", took, err)
	}
	if _, err := took.Decide("on", hash, true); err != ErrNoChange {
		t.Errorf("twice: %v", err)
	}
	if len(st.Changes) != 2 {
		t.Error("the state before was changed")
	}

	// Kept: it does not ask again, until the source changes the rule again.
	kept, err := st.Decide("on", hash, false)
	if err != nil {
		t.Fatal(err)
	}
	kept, d = Plan(kept, src, r2, t2, running, nil)
	if len(kept.Changes) != 1 || d.Any() || !strings.Contains(kept.rule("on").YAML, `"/1"`) {
		t.Fatalf("kept: %+v, %+v", kept.Changes, d)
	}
	r3, t3 := release(3, pack("a", rule("on", `req.path == "/3"`, block)))
	kept, d = Plan(kept, src, r3, t3, running, nil)
	if !slices.Contains(d.Waiting, "team.on") || len(kept.Kept) != 0 {
		t.Fatalf("changed again: %+v, %+v", kept, d)
	}

	// A removal taken.
	i = slices.IndexFunc(st.Changes, func(c Change) bool { return c.ID == "gone" })
	if took, err = st.Decide("gone", st.Changes[i].Hash, true); err != nil || took.rule("gone") != nil {
		t.Errorf("removal: %+v, %v", took, err)
	}
}

// What a rule is published as does not decide for one that runs in shadow:
// a source that turns mode: shadow into enforce would let itself decide.
func TestASourceDoesNotEnforceItself(t *testing.T) {
	src := source(t, key(t), nil)
	r1, t1 := release(1, pack("a", rule("x", `req.path == "/1"`, block+"    mode: shadow\n")))
	st, _ := Plan(nil, src, r1, t1, nil, nil)
	r2, t2 := release(2, pack("a", rule("x", `req.path == "/1"`, block)))
	st, _ = Plan(st, src, r2, t2, map[string]Running{"team.x": {Mode: engine.ModeShadow}}, nil)
	rules, _ := st.Load(src, "f", func(string) bool { return false })
	if len(rules) != 1 || rules[0].Meta().Mode != engine.ModeShadow {
		t.Fatalf("%+v", rules[0].Meta())
	}
}

func TestTitlesFollowAtOnce(t *testing.T) {
	src := source(t, key(t), nil)
	r1, t1 := release(1, pack("a", rule("x", `req.path == "/1"`, block)))
	st, _ := Plan(nil, src, r1, t1, nil, nil)
	p := pack("a", rule("x", `req.path == "/1"`, block))
	p.YAML = strings.Replace(p.YAML, "The rule x", "Better said", 1)
	r2, t2 := release(2, p)
	st, d := Plan(st, src, r2, t2, enforced("team.x"), nil)
	if len(st.Changes) != 0 || d.Any() || !strings.Contains(st.rule("x").YAML, "Better said") {
		t.Fatalf("%+v, %+v", st, d)
	}
}

func TestWhatOthersMayNotDo(t *testing.T) {
	k := key(t)
	rel, txt := release(1, pack("a",
		rule("lets-in", `true`, "    action: allow\n"),
		rule("lowers", `true`, "    score: -50\n"),
		rule("reports", `true`, block+"    report: [web_app_attack]\n"),
		rule("newer", `true`, block+"    only_on: [shop]\n"),
		rule("broken", `nope(`, block),
		rule("fine", `req.path == "/x"`, block),
		rule("fine", `true`, block)),
		Pack{Name: "b", YAML: "rules: {"})
	st, _ := Plan(nil, source(t, k, nil), rel, txt, nil, nil)
	if len(st.Rules) != 1 || st.Rules[0].ID != "fine" || !strings.Contains(st.Rules[0].YAML, "/x") || len(st.Refused) != 7 {
		t.Fatalf("review: %+v\n%+v", st.Rules, st.Refused)
	}
	st, _ = Plan(nil, source(t, k, func(s *Source) { s.Trust = TrustFull }), rel, txt, nil, nil)
	if len(st.Rules) != 4 {
		t.Fatalf("full: %+v\n%+v", st.Rules, st.Refused)
	}
}

// A rule this version cannot read is not one the source removed, and a pack
// it cannot read removes none of its rules.
func TestUnreadIsNotRemoved(t *testing.T) {
	src := source(t, key(t), nil)
	r1, t1 := release(1, pack("a", rule("x", `req.path == "/1"`, block)), pack("b", rule("y", `req.path == "/1"`, block)))
	st, _ := Plan(nil, src, r1, t1, nil, nil)
	r2, t2 := release(2, pack("a", rule("x", `req.path == "/2"`, block+"    only_on: [shop]\n")), Pack{Name: "b", YAML: "rules: {"})
	st, d := Plan(st, src, r2, t2, enforced("team.x", "team.y"), nil)
	if len(st.Rules) != 2 || len(st.Changes) != 0 || d.Any() {
		t.Fatalf("%+v, %+v", st, d)
	}
}

func TestPacks(t *testing.T) {
	k := key(t)
	only := source(t, k, func(s *Source) { s.Packs = []string{"a"} })
	rel, txt := release(1, pack("a", rule("x", `true`, block)), pack("b", rule("y", `true`, block)))
	st, _ := Plan(nil, only, rel, txt, nil, nil)
	if len(st.Rules) != 1 || !slices.Equal(st.Packs, []string{"a"}) {
		t.Fatalf("%+v", st)
	}
	if st.PlannedFor(source(t, k, nil)) || !st.PlannedFor(only) {
		t.Error("other settings are another plan")
	}
	// A pack unticked goes at once, though enforced: someone said so.
	all, _ := Plan(nil, source(t, k, nil), rel, txt, nil, nil)
	rules, _ := all.Load(only, "f", func(string) bool { return false })
	if len(rules) != 1 {
		t.Errorf("before the next plan: %d rules", len(rules))
	}
	st, d := Plan(all, only, rel, txt, enforced("team.x", "team.y"), nil)
	if len(st.Rules) != 1 || len(st.Changes) != 0 || len(d.Removed) != 0 {
		t.Errorf("%+v, %+v", st, d)
	}
}

// The copies of a preset's packs that came with the image: what of them runs
// is in force, whatever it says of the release.
func TestPresetStandsInForTheImage(t *testing.T) {
	src := Source{Preset: "tempeh"}
	if err := src.Resolve(); err != nil {
		t.Fatal(err)
	}
	image := pack("a", rule("same", `req.path == "/1"`, block), rule("moved", `req.path == "/1"`, block))
	now := pack("a", rule("same", `req.path == "/1"`, block), rule("moved", `req.path == "/2"`, block), rule("fresh", `req.path == "/1"`, block))
	rel := NewRelease("tempeh", "", []Pack{now}, []string{KnownAs("a", []byte(image.YAML))}, nil, time.Now())
	dir := t.TempDir()
	file, edited := filepath.Join(dir, "a.yaml"), filepath.Join(dir, "edited", "a.yaml")
	os.Mkdir(filepath.Dir(edited), 0o755)
	os.WriteFile(file, []byte(strings.ReplaceAll(image.YAML, "\n", "\r\n")), 0o644) // a checkout on Windows
	os.WriteFile(edited, []byte(image.YAML+"# mine\n"), 0o644)

	local := LocalCopies(src, rel, []string{file, edited})
	if len(local) != 2 {
		t.Fatalf("copies: %+v", local)
	}
	running := map[string]Running{"same": {engine.ModeEnforce, true}, "moved": {engine.ModeEnforce, true}}
	b, _ := json.Marshal(rel)
	st, d := Plan(nil, src, rel, string(b), running, local)
	if r := st.rule("same"); r == nil || r.Base != "" {
		t.Errorf("same: %+v", r)
	}
	if r := st.rule("moved"); r == nil || !strings.Contains(r.YAML, `"/1"`) {
		t.Errorf("moved: %+v", r)
	}
	if st.rule("fresh").Base != engine.ModeShadow || !slices.Equal(d.New, []string{"fresh"}) || !slices.Equal(d.Waiting, []string{"moved"}) {
		t.Errorf("%+v", d)
	}
	for f, want := range map[string]bool{file: true, edited: false} {
		data, _ := os.ReadFile(f)
		if st.CopyOf(src, f, data) != want {
			t.Errorf("%s: a copy: %v", f, !want)
		}
	}
	// And its packs are known, for whoever compares a rule with tempeh's own.
	if p := st.OwnPacks(src); len(p) != 1 || p[0].Name != "a" {
		t.Errorf("own packs: %+v", p)
	}
	if p := st.OwnPacks(Source{Name: "tempeh"}); p != nil {
		t.Errorf("someone else's packs taken for tempeh's own: %+v", p)
	}
	// Only for the packs planned: a pack ticked since is the image's until
	// the plan covers it.
	st.Packs = nil
	data, _ := os.ReadFile(file)
	if st.CopyOf(src, file, data) {
		t.Error("a file stood in for before its rules were there")
	}
}

func TestStateSurvivesTheDisk(t *testing.T) {
	src := source(t, key(t), nil)
	rel, txt := release(1, pack("a", rule("x", `req.path == "/1"`, block)))
	st, _ := Plan(nil, src, rel, txt, nil, nil)
	b, err := st.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeState(b)
	if err != nil {
		t.Fatal(err)
	}
	if b2, _ := got.Encode(); string(b2) != string(b) {
		t.Error("it changed on the way")
	}
	if _, _, ok := got.Reopen(src); !ok {
		t.Error("its release does not open")
	}
	if _, _, ok := got.Reopen(source(t, key(t), nil)); ok {
		t.Error("its release opens for another key")
	}
	if rules, _ := got.Load(source(t, key(t), nil), "f", func(string) bool { return false }); len(rules) != 0 {
		t.Error("another key's rules run")
	}
	if n, ok := StateName(StateFile("/x", "team")); !ok || n != "team" {
		t.Error(n, ok)
	}
}

// The rules of the image, every one: read from a pack, each reads by itself
// as it does in its file, whatever its style, and is one a preset brings.
func TestTempehsOwnPacks(t *testing.T) {
	files, _ := filepath.Glob("../../policies/*.yaml")
	if len(files) == 0 {
		t.Fatal("no policies")
	}
	src := Source{Preset: "tempeh"}
	if err := src.Resolve(); err != nil {
		t.Fatal(err)
	}
	var packs []Pack
	want := 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		want += strings.Count("\n"+string(data), "\n  - id:")
		packs = append(packs, Pack{Name: strings.TrimSuffix(filepath.Base(f), ".yaml"), YAML: string(data)})
	}
	rel := NewRelease("tempeh", "", packs, nil, nil, time.Now())
	st, _ := Plan(nil, src, rel, "", nil, nil)
	if len(st.Rules) != want || len(st.Refused) != 0 {
		t.Errorf("%d of %d rules, refused: %+v", len(st.Rules), want, st.Refused)
	}
	rules, errs := st.Load(src, "f", func(string) bool { return false })
	if len(rules) != want || len(errs) != 0 {
		t.Errorf("%d of %d compile, %v", len(rules), want, errs)
	}
}

// What the repository publishes: signed with the key built in, and nothing
// in it that a preset would not take. Rules changed since wait for the next
// signature.
func TestTheReleasePublished(t *testing.T) {
	data, err := os.ReadFile("../../rules/release.json")
	if err != nil {
		t.Fatal(err)
	}
	src := Source{Preset: "tempeh"}
	if err := src.Resolve(); err != nil {
		t.Fatal(err)
	}
	rel, txt, err := Open(data, src.keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := Accepts(nil, src, rel, txt); err != nil {
		t.Fatal(err)
	}
	st, _ := Plan(nil, src, rel, txt, nil, nil)
	if len(st.Rules) == 0 || len(st.Refused) != 0 {
		t.Errorf("%d rules, refused: %+v", len(st.Rules), st.Refused)
	}
}

func TestRulesAreCutOutAsWritten(t *testing.T) {
	p := Pack{Name: "a", YAML: `# The pack.
x: &tag [recon]
rules:
  # First section.
  - id: folded
    when: >
      req.path == "/a" ||
        req.path == "/b"
    # Why.
    action: block   # at once

  # Second section.
  - {id: flow, when: 'req.path == "/x"', action: block}
  - id: alias
    tags: *tag
    when: req.path == "/y"
  -   id: wide
      when: |
        req.path == "/z"

      action: block
other: 1
`}
	list, err := entries(p)
	if err != nil || len(list) != 4 {
		t.Fatalf("%d, %v", len(list), err)
	}
	// One that leans on another part of the file is not taken: alone it
	// would not be the rule its author wrote.
	for _, e := range list {
		if (e.hash == "") != (e.ID == "alias") {
			t.Errorf("%s:\n%s", e.ID, e.YAML)
		}
	}
	if want := "id: folded\nwhen: >\n  req.path == \"/a\" ||\n    req.path == \"/b\"\n# Why.\naction: block   # at once\n"; list[0].YAML != want {
		t.Errorf("folded:\n%q", list[0].YAML)
	}
	if want := "id: wide\nwhen: |\n  req.path == \"/z\"\n\naction: block\n"; list[3].YAML != want {
		t.Errorf("wide:\n%q", list[3].YAML)
	}
}
