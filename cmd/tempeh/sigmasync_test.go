package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/state"
)

func webRuleYAML(id, title string) string {
	return "title: " + title + "\nid: " + id + "\nstatus: test\nlevel: high\nlogsource:\n  category: webserver\n" +
		"detection:\n  sel:\n    cs-uri-query|contains: '/" + id + "'\n  condition: sel\n"
}

const badRule = "title: x\nid: bad\nlogsource:\n  category: webserver\ndetection: {sel: {cs-uri|windash: x}, condition: sel}\n"

func archive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		tw.WriteHeader(&tar.Header{Name: "sigma-master/" + name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
		tw.Write([]byte(data))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// worker is one tempeh process as far as the sync is concerned.
type worker struct {
	cfg    *config.Config
	modes  *state.RuleModes
	rs     atomic.Pointer[engine.RuleSet]
	syncer *sigmaSyncer
}

func newWorker(t *testing.T, dir string, srv *httptest.Server) *worker {
	t.Helper()
	bundled := filepath.Join(dir, "image")
	cfgFile := filepath.Join(dir, "tempeh.yaml")
	os.WriteFile(cfgFile, []byte(`
policies: []
sigma:
  paths: [`+bundled+`]
  sync: {every: 1h, dir: `+filepath.Join(dir, "sigmahq")+`, url: `+srv.URL+`}
state: {rule_modes_file: `+filepath.Join(dir, "modes.json")+`}
`), 0o644)
	cfg, err := config.Load(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	w := &worker{cfg: cfg}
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
	w.syncer = &sigmaSyncer{cfg: func() *config.Config { return cfg }, rules: w.rs.Load, modes: w.modes, reload: reload,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), client: srv.Client()}
	return w
}

func (w *worker) rule(id string) *engine.Meta {
	for _, r := range w.rs.Load().Rules {
		if r.Meta().ID == id {
			return r.Meta()
		}
	}
	return nil
}

// An image SigmaHQ rule the first sync brings unchanged is still untried:
// it ran in shadow only because it came with the image, so the sync starts
// it in shadow like a new one, rather than enforcing its status at once.
func TestSigmaSyncImageRuleUnchanged(t *testing.T) {
	b := archive(t, map[string]string{"rules/web/same.yml": webRuleYAML("same", "Build day")})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(b) }))
	defer srv.Close()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "image", "sigmahq"), 0o755)
	os.WriteFile(filepath.Join(dir, "image", "sigmahq", "same.yml"), []byte(webRuleYAML("same", "Build day")), 0o644)
	w := newWorker(t, dir, srv)
	if m := w.rule("same"); m == nil || m.Mode != engine.ModeShadow {
		t.Fatalf("before the sync: %+v", m)
	}
	res, err := w.syncer.sync(context.Background(), false)
	if err != nil || res == nil || !slices.Equal(res.New, []string{"same"}) || res.NewMode != "shadow" {
		t.Fatalf("first sync: %+v, %v", res, err)
	}
	if m := w.rule("same"); m == nil || m.Mode != engine.ModeShadow {
		t.Fatalf("after the sync: %+v", m)
	}
}

func TestSigmaSync(t *testing.T) {
	var body atomic.Pointer[[]byte]
	set := func(files map[string]string) { b := archive(t, files); body.Store(&b) }
	var downloads atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads.Add(1)
		w.Write(*body.Load())
	}))
	defer srv.Close()

	dir := t.TempDir()
	// The image keeps its copy of SigmaHQ in a sigmahq directory, as the
	// Dockerfile lays it out.
	os.MkdirAll(filepath.Join(dir, "image", "sigmahq"), 0o755)
	os.WriteFile(filepath.Join(dir, "image", "sigmahq", "old.yml"), []byte(webRuleYAML("old", "In the image")), 0o644)
	os.WriteFile(filepath.Join(dir, "image", "sigmahq", "keep.yml"), []byte(webRuleYAML("keep", "Image copy")), 0o644)
	a, b := newWorker(t, dir, srv), newWorker(t, dir, srv)

	set(map[string]string{
		"LICENSE":                   "DRL",
		"rules/web/keep.yml":        webRuleYAML("keep", "SigmaHQ copy"),
		"rules/web/fresh.yml":       webRuleYAML("fresh", "New in SigmaHQ"),
		"rules/windows/process.yml": "title: not web\nid: win\nlogsource: {category: process_creation}\ndetection: {sel: {a: b}, condition: sel}\n",
		"rules/web/unsupported.yml": badRule,
	})
	ctx := context.Background()
	res, err := a.syncer.sync(ctx, false)
	if err != nil || res == nil || !res.Changed || !slices.Equal(res.New, []string{"fresh"}) || res.NewMode != "shadow" ||
		!slices.Equal(res.Updated, []string{"keep"}) {
		t.Fatalf("first sync: %+v, %v", res, err)
	}
	if m := a.rule("fresh"); m == nil || m.Mode != engine.ModeShadow {
		t.Fatalf("new rule: %+v", m)
	}
	// Its content changed, so it is as untried as a new one: one changed
	// line can turn a rule that scored into one that matches everyone.
	if m := a.rule("keep"); m == nil || m.Title != "SigmaHQ copy" || m.Mode != engine.ModeShadow {
		t.Fatalf("a synced rule replaces the image's copy, in shadow: %+v", m)
	}
	// The image's SigmaHQ copy is in shadow until a sync brings the rule:
	// it came from the unsigned archive without that review.
	if m := a.rule("old"); m == nil || m.Mode != engine.ModeShadow {
		t.Fatalf("an image SigmaHQ rule the sync did not bring: %+v", m)
	}
	if a.rule("old") == nil {
		t.Fatal("image rules not in SigmaHQ stay")
	}

	// b is not due: a just checked. Once it picks up the pointer, it runs
	// the same rules.
	if res, err := b.syncer.sync(ctx, false); res != nil || err != nil || downloads.Load() != 1 {
		t.Fatalf("second worker synced too: %+v %v (%d downloads)", res, err, downloads.Load())
	}
	b.syncer.reload()
	if m := b.rule("fresh"); m == nil || m.Mode != engine.ModeShadow || b.rule("keep").Title != "SigmaHQ copy" {
		t.Fatalf("second worker: %+v", m)
	}

	// Unchanged: no new rule set.
	res, err = b.syncer.Sync(ctx)
	if err != nil || res.Changed || downloads.Load() != 2 {
		t.Fatalf("unchanged: %+v, %v", res, err)
	}

	// A broken download keeps the current rules.
	set(map[string]string{"rules/web/bad.yml": badRule})
	if _, err := a.syncer.Sync(ctx); err == nil {
		t.Fatal("a download where nothing loads was accepted")
	}
	st := a.syncer.Status()
	if st.Error == "" || st.Rules != 2 || st.Next.Sub(st.Checked) > 16*time.Minute {
		t.Fatalf("after a failure: %+v", st)
	}

	// The next set removes "keep" and brings "newer"; the rule set before
	// stays on disk, older ones go.
	first := st.Version
	set(map[string]string{"rules/web/fresh.yml": webRuleYAML("fresh", "New in SigmaHQ"), "rules/web/newer.yml": webRuleYAML("newer", "Newer")})
	time.Sleep(1100 * time.Millisecond) // a new version name
	res, err = a.syncer.Sync(ctx)
	if err != nil || !slices.Equal(res.New, []string{"newer"}) || !slices.Equal(res.Removed, []string{"keep"}) {
		t.Fatalf("second set: %+v, %v", res, err)
	}
	if m := a.rule("keep"); m == nil || m.Title != "Image copy" {
		t.Fatalf("removed from SigmaHQ: the image's copy runs again: %+v", m)
	}
	// Someone enforced "fresh" after watching it; SigmaHQ then changes it.
	// The new content is untried: back to shadow.
	a.modes.Set("fresh", engine.ModeEnforce)
	set(map[string]string{"rules/web/fresh.yml": webRuleYAML("fresh", "Third")})
	time.Sleep(1100 * time.Millisecond)
	if _, err := a.syncer.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if m := a.modes.All()["fresh"]; m != engine.ModeShadow {
		t.Errorf("an enforced rule that changed: %q", m)
	}
	if _, err := os.Stat(filepath.Join(dir, "sigmahq", first)); !os.IsNotExist(err) {
		t.Errorf("oldest rule set not removed: %v", err)
	}
}

// Regression: a SigmaHQ rule that reuses the id of a local rule (tempeh's
// own, whose ids are public, or the operator's) is left out of the sync.
// It would have replaced the local rule (the synced set outranks
// sigma.paths), and a deprecated one would have removed it unannounced.
func TestSigmaSyncLeavesLocalRulesAlone(t *testing.T) {
	var body atomic.Pointer[[]byte]
	set := func(files map[string]string) { b := archive(t, files); body.Store(&b) }
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(*body.Load()) }))
	defer srv.Close()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "image", "local"), 0o755)
	os.WriteFile(filepath.Join(dir, "image", "local", "ssrf.yml"), []byte(webRuleYAML("6f1e2a0c-local", "Local detection")), 0o644)
	a := newWorker(t, dir, srv)
	ctx := context.Background()

	set(map[string]string{
		"rules/web/x.yml":     webRuleYAML("6f1e2a0c-local", "Harmless upstream rule"),
		"rules/web/other.yml": webRuleYAML("other", "Something else"),
	})
	res, err := a.syncer.sync(ctx, false)
	if err != nil || !slices.Equal(res.Refused, []string{"6f1e2a0c-local"}) || slices.Contains(res.Updated, "6f1e2a0c-local") {
		t.Fatalf("sync: %+v, %v", res, err)
	}
	if m := a.rule("6f1e2a0c-local"); m == nil || m.Title != "Local detection" || m.Mode != engine.ModeEnforce {
		t.Fatalf("the local rule was replaced: %+v", m)
	}

	deprecated := webRuleYAML("6f1e2a0c-local", "Deprecated upstream rule")
	deprecated = deprecated[:len("title: Deprecated upstream rule\nid: 6f1e2a0c-local\n")] + "status: deprecated\n" +
		deprecated[len("title: Deprecated upstream rule\nid: 6f1e2a0c-local\nstatus: test\n"):]
	set(map[string]string{"rules/web/x.yml": deprecated, "rules/web/other.yml": webRuleYAML("other", "Something else"),
		"rules/web/more.yml": webRuleYAML("more", "More")})
	time.Sleep(1100 * time.Millisecond) // a new version name
	if res, err := a.syncer.Sync(ctx); err != nil || !slices.Equal(res.Refused, []string{"6f1e2a0c-local"}) {
		t.Fatalf("deprecated copy: %+v, %v", res, err)
	}
	if m := a.rule("6f1e2a0c-local"); m == nil || m.Title != "Local detection" {
		t.Fatalf("a deprecated copy removed the local rule: %+v", m)
	}
}
