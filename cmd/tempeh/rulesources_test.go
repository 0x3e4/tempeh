package main

import (
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

// publisher serves a signed release, as a web server would.
type publisher struct {
	t     *testing.T
	key   ed25519.PrivateKey
	srv   *httptest.Server
	body  atomic.Pointer[[]byte]
	tag   atomic.Int64
	code  atomic.Int64
	gets  atomic.Int64
	fresh atomic.Int64 // answered with a body
	prev  *rulesource.Release
}

func newPublisher(t *testing.T) *publisher {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &publisher{t: t, key: key}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.gets.Add(1)
		if c := p.code.Load(); c != 0 {
			w.Header().Set("Location", "https://example.com/elsewhere")
			w.WriteHeader(int(c))
			return
		}
		tag := `"` + time.Unix(p.tag.Load(), 0).UTC().Format("150405") + `"`
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		p.fresh.Add(1)
		w.Write(*p.body.Load())
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// client reaches the publisher under the name in the test's config.
func (p *publisher) client() *http.Client {
	c := rulesource.Client()
	tr := p.srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, p.srv.Listener.Addr().String())
	}
	c.Transport = tr
	return c
}

func (p *publisher) publish(rules string) {
	p.t.Helper()
	rel := rulesource.NewRelease("team", "", []rulesource.Pack{{Name: "web", YAML: "rules:\n" + rules}}, nil, p.prev, time.Now())
	data, err := rulesource.Sign(rel, p.key)
	if err != nil {
		p.t.Fatal(err)
	}
	p.prev = rel
	p.body.Store(&data)
	p.tag.Add(1)
}

func pathRule(id, path string) string {
	return "  - {id: " + id + ", title: Rule " + id + ", when: 'req.path == \"" + path + "\"', action: block}\n"
}

type sourceWorker struct {
	cfg    *config.Config
	modes  *state.RuleModes
	rs     atomic.Pointer[engine.RuleSet]
	syncer *sourceSyncer
}

func newSourceWorker(t *testing.T, dir string, p *publisher, trust string) *sourceWorker {
	t.Helper()
	slash := filepath.ToSlash(dir)
	f := filepath.Join(dir, "tempeh.yaml")
	os.WriteFile(f, []byte(`
policies: []
rule_sources:
  every: 1h
  sources: [{name: team, url: https://example.com/rules/, key: "`+rulesource.KeyText(p.key.Public().(ed25519.PublicKey))+`", trust: `+trust+`}]
state: {bans_file: `+slash+`/bans.json, rule_modes_file: `+slash+`/modes.json}
`), 0o644)
	cfg, err := config.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	w := &sourceWorker{cfg: cfg}
	if w.modes, err = state.NewRuleModes(cfg.State.RuleModesFile); err != nil {
		t.Fatal(err)
	}
	reload := func() (*config.Diagnostics, error) {
		w.modes.Refresh()
		rs, d := cfg.BuildRules(w.modes.All(), nil)
		w.rs.Store(rs)
		return d, nil
	}
	reload()
	w.syncer = &sourceSyncer{cfg: func() *config.Config { return cfg }, rules: w.rs.Load, reload: reload,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), client: p.client(), secrets: func() map[string]string { return nil }}
	return w
}

func (w *sourceWorker) mode(id string) engine.Mode {
	for _, r := range w.rs.Load().Rules {
		if r.Meta().ID == id {
			return r.Meta().Mode
		}
	}
	return ""
}

func (w *sourceWorker) source() rulesource.Source { return w.cfg.RuleSources.Sources[0] }

func TestRuleSourceSync(t *testing.T) {
	ctx := context.Background()
	p := newPublisher(t)
	p.publish(pathRule("a", "/1") + pathRule("b", "/1"))
	dir := t.TempDir()
	w, other := newSourceWorker(t, dir, p, "review"), newSourceWorker(t, dir, p, "review")

	d, err := w.syncer.sync(ctx, w.source(), false)
	if err != nil || d == nil || !slices.Equal(d.New, []string{"team.a", "team.b"}) {
		t.Fatalf("first: %+v, %v", d, err)
	}
	if w.mode("team.a") != engine.ModeShadow {
		t.Errorf("a new rule: %q", w.mode("team.a"))
	}
	// The other worker's turn is not due: one download for all of them.
	if d, err := other.syncer.sync(ctx, other.source(), false); d != nil || err != nil || p.gets.Load() != 1 {
		t.Errorf("the other worker: %+v, %v, %d downloads", d, err, p.gets.Load())
	}
	// Asked for, it looks, and the publisher answers that nothing is new.
	if _, err := w.syncer.Sync(ctx, w.source()); err != nil || p.gets.Load() != 2 || p.fresh.Load() != 1 {
		t.Errorf("asked: %v, %d downloads, %d with a body", err, p.gets.Load(), p.fresh.Load())
	}

	// Enforced on the other worker a moment ago: this one must see it.
	if err := other.modes.Set("team.a", engine.ModeEnforce); err != nil {
		t.Fatal(err)
	}
	p.publish(pathRule("a", "/2") + pathRule("b", "/2"))
	d, err = w.syncer.Sync(ctx, w.source())
	if err != nil || !slices.Equal(d.Waiting, []string{"team.a"}) || !slices.Equal(d.Updated, []string{"team.b"}) {
		t.Fatalf("a change: %+v, %v", d, err)
	}
	if w.mode("team.a") != engine.ModeEnforce || w.mode("team.a@next") != engine.ModeShadow {
		t.Errorf("both versions: %q, %q", w.mode("team.a"), w.mode("team.a@next"))
	}

	st, _ := rulesource.ReadState(w.cfg.RuleSourcesDir(), "team")
	hash := st.Changes[0].Hash
	if err := w.syncer.Decide(w.source(), "team.a", "other", true); err != rulesource.ErrChanged {
		t.Errorf("another hash: %v", err)
	}
	if err := w.syncer.Decide(w.source(), "a", hash, true); err != rulesource.ErrNoChange {
		t.Errorf("without the source's name: %v", err)
	}
	if err := other.syncer.Decide(other.source(), "team.a", hash, true); err != nil {
		t.Fatal(err)
	}
	if other.mode("team.a") != engine.ModeEnforce || other.mode("team.a@next") != "" {
		t.Errorf("taken: %q, %q", other.mode("team.a"), other.mode("team.a@next"))
	}
	if err := w.syncer.Decide(w.source(), "team.a", hash, true); err != rulesource.ErrNoChange {
		t.Errorf("twice: %v", err)
	}
	if st, _ = rulesource.ReadState(w.cfg.RuleSourcesDir(), "team"); !strings.Contains(st.Text(w.source(), "team.a"), "/2") {
		t.Errorf("in force: %s", st.Text(w.source(), "team.a"))
	}
}

// Whatever goes wrong at the source, the rules it brought before stay, and
// the reason is kept for the dashboard.
func TestRuleSourceFailuresKeepTheRules(t *testing.T) {
	ctx := context.Background()
	p := newPublisher(t)
	p.publish(pathRule("a", "/1"))
	first := *p.body.Load()
	w := newSourceWorker(t, t.TempDir(), p, "full")
	if _, err := w.syncer.Sync(ctx, w.source()); err != nil {
		t.Fatal(err)
	}
	if w.mode("team.a") != engine.ModeEnforce {
		t.Fatalf("trust full: %q", w.mode("team.a"))
	}
	p.publish(pathRule("a", "/2"))
	if _, err := w.syncer.Sync(ctx, w.source()); err != nil {
		t.Fatal(err)
	}
	second := *p.body.Load()
	fails := func(what, want string) {
		t.Helper()
		_, err := w.syncer.Sync(ctx, w.source())
		c := w.syncer.Checked(w.source())
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(c.Error, want) {
			t.Errorf("%s: %v; kept: %q", what, err, c.Error)
		}
		if c.Next.Sub(c.Checked) > 16*time.Minute {
			t.Errorf("%s: looks again only at %v", what, c.Next)
		}
		if w.mode("team.a") != engine.ModeEnforce {
			t.Errorf("%s: the rule is gone", what)
		}
	}
	p.code.Store(302)
	fails("a redirect", "redirect")
	p.code.Store(503)
	fails("an error", "503")
	p.code.Store(0)

	p.body.Store(&first)
	p.tag.Add(1)
	fails("an older release", "older")
	bad := []byte(strings.Replace(string(second), "/2", "/3", 1))
	p.body.Store(&bad)
	p.tag.Add(1)
	fails("changed on the way", "sign")
	page := []byte("<html>")
	p.body.Store(&page)
	p.tag.Add(1)
	fails("a page", "")

	p.body.Store(&second)
	p.tag.Add(1)
	if _, err := w.syncer.Sync(ctx, w.source()); err != nil || w.syncer.Checked(w.source()).Error != "" {
		t.Errorf("well again: %v, %q", err, w.syncer.Checked(w.source()).Error)
	}
	st, _ := rulesource.ReadState(w.cfg.RuleSourcesDir(), "team")
	if !strings.Contains(st.Text(w.source(), "team.a"), "/2") {
		t.Error("the rule in force is not the last good one")
	}
}

func TestCheckPacks(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rule := "# A pack for the test.\nrules:\n  - {id: a-rule, title: A, when: 'req.path == \"/1\"', action: block}\n"
	if err := cmdRules([]string{"check", dir}); err == nil {
		t.Error("an empty directory is in order")
	}
	if err := cmdRules([]string{"check", filepath.Join(dir, "missing.yaml")}); err == nil {
		t.Error("a file that is not there is in order")
	}
	write("shop.yaml", rule)
	if err := cmdRules([]string{"check", "-own", "../../policies", dir}); err != nil {
		t.Error(err)
	}
	write("notes.txt", "x")
	os.MkdirAll(filepath.Join(dir, "more"), 0o755)
	write("more/shop2.yaml", "# A pack nobody would see.\nrules:\n  - {id: b-rule, title: B, when: 'req.path == \"/2\"', action: block}\n")
	want := "2 to put right"
	if os.Symlink(filepath.Join(dir, "shop.yaml"), filepath.Join(dir, "link.yaml")) == nil {
		want = "3 to put right"
	}
	if err := cmdRules([]string{"check", dir}); err == nil || err.Error() != want {
		t.Errorf("what does not belong there: %v, not %s", err, want)
	}
	for _, f := range []string{"notes.txt", "more", "link.yaml"} {
		os.RemoveAll(filepath.Join(dir, f))
	}
	write("twin.yaml", rule)
	if err := cmdRules([]string{"check", dir}); err == nil || !strings.Contains(err.Error(), "1 to put right") {
		t.Errorf("an id in two packs: %v", err)
	}
}

func TestPublish(t *testing.T) {
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	if err := cmdRules([]string{"keygen", "-o", at("k")}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(at("k"))
	if err := cmdRules([]string{"keygen", "-o", at("k")}); err == nil {
		t.Error("a key was overwritten")
	}
	if after, _ := os.ReadFile(at("k")); string(after) != string(before) {
		t.Error("the key changed")
	}
	key, err := rulesource.ReadPrivateKey(at("k"))
	if err != nil {
		t.Fatal(err)
	}
	pub := rulesource.KeyText(key.Public().(ed25519.PublicKey))
	os.WriteFile(at("web.yaml"), []byte("rules:\n"+pathRule("a", "/1")), 0o644)
	sign := func(files ...string) error {
		return cmdRules(append([]string{"sign", "-key", at("k"), "-name", "team", "-o", at("r.json")}, files...))
	}
	seq := func() int64 {
		data, _ := os.ReadFile(at("r.json"))
		rel, _, err := rulesource.Open(data, []string{pub})
		if err != nil {
			t.Fatal(err)
		}
		return rel.Sequence
	}
	if err := sign(at("web.yaml")); err != nil || seq() < 1 {
		t.Fatal(err, seq())
	}
	one := seq()
	if err := sign(at("web.yaml")); err != nil || seq() != one {
		t.Errorf("nothing changed: %v, %d", err, seq())
	}
	os.WriteFile(at("web.yaml"), []byte("rules:\n"+pathRule("a", "/2")), 0o644)
	if err := sign(at("web.yaml")); err != nil || seq() <= one {
		t.Errorf("changed: %v, %d", err, seq())
	}
	os.WriteFile(at("bad.yaml"), []byte("rules:\n  - {id: x, when: 'nope('}\n"), 0o644)
	if err := sign(at("bad.yaml")); err == nil {
		t.Error("a rule that does not compile was signed")
	}
	if err := cmdRules([]string{"verify", "-key", pub, at("r.json")}); err != nil {
		t.Error(err)
	}
	// Another key does not go on from this file.
	cmdRules([]string{"keygen", "-o", at("k2")})
	if err := cmdRules([]string{"sign", "-key", at("k2"), "-name", "team", "-o", at("r.json"), at("web.yaml")}); err == nil {
		t.Error("another key overwrote the release")
	}
	if err := cmdRules([]string{"sign", "-key", at("k"), "-key", at("k2"), "-name", "team", "-o", at("r.json"), at("web.yaml")}); err != nil {
		t.Error("moving to a new key:", err)
	}
}
