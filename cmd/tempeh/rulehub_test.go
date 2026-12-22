package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/redis"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

// hubWorker is a worker of a tempeh that shares its rules.
type hubWorker struct {
	*ruleHub
	conf  atomic.Pointer[config.Config]
	modes *state.RuleModes
	rs    atomic.Pointer[engine.RuleSet]
	dir   string
}

const hubTestHost = "rules.example.com"

func newHubWorker(t *testing.T, dir, more string, cl *cluster.Cluster) *hubWorker {
	t.Helper()
	w := &hubWorker{dir: dir}
	w.load(t, more)
	cfg := w.conf.Load()
	var err error
	if w.modes, err = state.NewRuleModes(cfg.State.RuleModesFile); err != nil {
		t.Fatal(err)
	}
	secrets, err := state.NewSecrets(stateFile(cfg, "secrets.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := state.NewHubNodes(stateFile(cfg, "rule-hub-nodes.json"), stateFile(cfg, "rule-hub-looks.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cl != nil {
		for _, err := range []error{secrets.Share(cl.Set("secrets")), nodes.Share(cl.Set("rule_hub_nodes"), cl.Set("rule_hub_looks")), w.modes.Share(cl.Set("rule_modes"))} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	w.ruleHub = &ruleHub{cfg: w.conf.Load, rules: w.rs.Load, secrets: secrets, nodes: nodes, cl: cl, version: "test",
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), wake: make(chan struct{}, 1)}
	w.reload()
	return w
}

// load reads the config anew, with more of it.
func (w *hubWorker) load(t *testing.T, more string) {
	t.Helper()
	slash := filepath.ToSlash(w.dir)
	f := filepath.Join(w.dir, "tempeh.yaml")
	os.WriteFile(f, []byte("policies: ["+slash+"/rules]\npolicies_dir: "+slash+"/added\n"+more+
		"\nstate: {bans_file: "+slash+"/bans.json, rule_modes_file: "+slash+"/modes.json}\n"), 0o644)
	cfg, err := config.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	w.conf.Store(cfg)
}

func (w *hubWorker) reload() {
	w.modes.Refresh()
	rs, _ := w.conf.Load().BuildRules(w.modes.All(), nil)
	w.rs.Store(rs)
}

func (w *hubWorker) number() int64 {
	if r := w.Release(); r != nil {
		return r.Number
	}
	return 0
}

func hubDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"rules/shop.yaml":    "rules:\n" + pathRule("cart", "/cart"),
		"rules/default.yaml": "rules:\n" + pathRule("tempehs", "/x"),
		"added/one.yml":      "rules:\n" + pathRule("one", "/1"),
	} {
		f := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(f), 0o755)
		if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const hubOn = "rule_hub: {host: " + hubTestHost + "}\n"

// One worker publishes for all, only what changed, and says why it cannot.
func TestRuleHubPublishes(t *testing.T) {
	dir := hubDir(t)
	a, b := newHubWorker(t, dir, "", nil), newHubWorker(t, dir, hubOn, nil)
	a.look()
	if _, err := os.Stat(filepath.Join(dir, "secrets.json")); err == nil || a.Release() != nil {
		t.Error("off, it makes a key or publishes")
	}
	a.load(t, hubOn)
	a.look()
	b.look()
	first := a.number()
	if first == 0 || b.number() != first || b.lead != nil || a.lead == nil {
		t.Fatalf("release %d and %d", first, b.number())
	}
	p := a.Published()
	if len(p.Packs) != 2 || p.Packs[0].Name != "added" || p.Packs[1].Name != "shop" || p.Error != "" || p.Packs[1].Rules != 1 {
		t.Errorf("published: %+v", p)
	}
	ka, _ := a.Key()
	if kb, err := b.Key(); err != nil || kb != ka || !strings.HasPrefix(ka, "ed25519:") {
		t.Errorf("the key: %q, %q, %v", ka, kb, err)
	}
	a.look()
	if a.number() != first {
		t.Error("published anew with nothing new")
	}

	// A mode changed here is one of the release.
	if err := b.modes.Set("cart", engine.ModeShadow); err != nil {
		t.Fatal(err)
	}
	b.reload()
	b.look() // it does not lead
	if b.number() != first {
		t.Error("the worker that does not lead published")
	}
	a.reload()
	a.look()
	b.look()
	second := b.number()
	if second <= first || !strings.Contains(string(b.Release().Data), "shadow") {
		t.Errorf("a mode: release %d after %d", second, first)
	}

	// A file that does not read: what is published stays, and says why.
	broken := filepath.Join(dir, "rules", "shop.yaml")
	good, _ := os.ReadFile(broken)
	os.WriteFile(broken, []byte("rules: ["), 0o644)
	a.reload()
	a.look()
	b.look()
	if a.number() != second || !strings.Contains(b.Published().Error, "shop.yaml") {
		t.Errorf("a broken file: release %d, %q", a.number(), b.Published().Error)
	}
	// One that is gone is not one without rules either.
	os.Rename(filepath.Join(dir, "rules"), filepath.Join(dir, "away"))
	a.reload()
	a.look()
	if a.number() != second || a.Published().Error == "" {
		t.Errorf("files gone: release %d, %q", a.number(), a.Published().Error)
	}
	os.Rename(filepath.Join(dir, "away"), filepath.Join(dir, "rules"))
	os.WriteFile(broken, good, 0o644)
	a.reload()
	a.look()
	if a.number() != second || a.Published().Error != "" {
		t.Errorf("mended: release %d, %q", a.number(), a.Published().Error)
	}

	// A rule being added: its file is there before its mode is. What counts
	// is what runs.
	os.WriteFile(filepath.Join(dir, "added", "two.yml"), []byte("rules:\n"+pathRule("two", "/2")), 0o644)
	a.look()
	if a.number() != second {
		t.Error("published before it was loaded")
	}
	a.modes.Set("two", engine.ModeShadow)
	a.reload()
	a.look()
	third := a.number()
	if rel, _, err := rulesource.Open(a.Release().Data, []string{ka}); err != nil || third <= second {
		t.Errorf("a rule added: release %d, %v", third, err)
	} else if i := slices.IndexFunc(rel.Packs, func(p rulesource.Pack) bool { return p.Name == "added" }); !strings.Contains(rel.Packs[i].YAML, "mode: shadow") {
		t.Errorf("added in shadow, published as:\n%s", rel.Packs[i].YAML)
	}

	// The worker that led is gone: another takes over.
	a.lead()
	os.Remove(filepath.Join(dir, "added", "one.yml"))
	os.Remove(filepath.Join(dir, "added", "two.yml"))
	b.reload()
	b.look()
	if b.number() <= third || b.lead == nil || len(b.Published().Packs) != 1 {
		t.Errorf("taken over: %d, %+v", b.number(), b.Published())
	}

	// The key is lost: what it signed is not handed out any more.
	b.secrets.Set(state.SecretRuleHub, "", "")
	b.look()
	if kb, _ := b.Key(); kb == ka || b.Release() == nil {
		t.Error("a new key, and a release with it")
	} else if _, _, err := rulesource.Open(b.Release().Data, []string{kb}); err != nil {
		t.Error(err)
	}
}

// With Redis, nothing is published before the rules added on other hosts are
// loaded here: without them they would be gone from the nodes.
func TestRuleHubWaitsForMirror(t *testing.T) {
	w := newHubWorker(t, hubDir(t), hubOn, nil)
	w.hold.Store(true)
	w.look()
	if w.Release() != nil {
		t.Fatal("published while held")
	}
	was := w.mirrored(true, nil) // brought some
	was = w.mirrored(false, was) // not reloaded since
	if !w.hold.Load() {
		t.Fatal("let go before the rules were loaded")
	}
	w.reload()
	if w.mirrored(false, was); w.hold.Load() {
		t.Fatal("still held")
	}
	w.look()
	if w.Release() == nil {
		t.Error("not published")
	}
	w.hold.Store(true)
	if w.mirrored(false, nil); w.hold.Load() {
		t.Error("held with nothing to bring")
	}
}

// A hub and a node, over tempeh's own front: joined with the code, the node
// has the hub's rules, follows them, and is out once its token is.
func TestRuleHubToNode(t *testing.T) {
	ctx := context.Background()
	hub := newHubWorker(t, hubDir(t), hubOn, nil)
	hub.look()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	bans, _ := state.NewBans("")
	evlog, _ := events.Open(hub.conf.Load().Events)
	srv, err := edge.New(hub.conf.Load(), engine.New(hub.rs.Load()), state.NewTracker(1000, time.Hour), bans, evlog, discard)
	if err != nil {
		t.Fatal(err)
	}
	srv.RuleHub = hub
	front := httptest.NewUnstartedServer(srv)
	front.StartTLS()
	defer front.Close()

	n, token, err := hub.nodes.Add("office", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := hub.Key()
	j, err := rulesource.ParseJoin(rulesource.Join{Name: "home", URL: hub.conf.Load().RuleHub.URL(), Key: key, Token: token}.Code())
	if err != nil {
		t.Fatal(err)
	}

	client := rulesource.Client()
	tr := front.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = "example.com" // the test certificate's
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, front.Listener.Addr().String())
	}
	client.Transport = tr
	node := newHubWorker(t, t.TempDir(), "rule_sources: {sources: [{name: home, url: '"+j.URL+"', key: '"+j.Key+"', trust: full, every: 5m}]}", nil)
	secrets := map[string]string{state.SecretRuleSource + "home": j.URL + " " + j.Token}
	sync := &sourceSyncer{cfg: node.conf.Load, rules: node.rs.Load, reload: func() (*config.Diagnostics, error) { node.reload(); return nil, nil },
		log: discard, client: client, secrets: func() map[string]string { return secrets }}
	src := node.conf.Load().RuleSources.Sources[0]
	mode := func(id string) engine.Mode {
		for _, r := range node.rs.Load().Rules {
			if r.Meta().ID == id {
				return r.Meta().Mode
			}
		}
		return ""
	}

	d, err := sync.sync(ctx, src, false)
	if err != nil || d == nil || !slices.Equal(d.New, []string{"home.cart", "home.one"}) || mode("home.cart") != engine.ModeEnforce {
		t.Fatalf("joined: %+v, %v", d, err)
	}
	if st := sync.readStatus(src); st.Next.Sub(st.Checked) != 5*time.Minute {
		t.Errorf("the next look is in %s", st.Next.Sub(st.Checked))
	}
	if _, looks := hub.nodes.List(); looks[n.ID].Release != hub.number() {
		t.Errorf("on the hub: %+v", looks)
	}
	hub.modes.Set("cart", engine.ModeOff)
	hub.reload()
	hub.look()
	if _, err := sync.Sync(ctx, src); err != nil || mode("home.cart") != engine.ModeOff {
		t.Errorf("turned off on the hub: %q, %v", mode("home.cart"), err)
	}

	hub.nodes.Remove(n.ID)
	if _, err := sync.Sync(ctx, src); err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), token) || mode("home.one") == "" {
		t.Errorf("taken back: %v", err)
	}
	delete(secrets, state.SecretRuleSource+"home")
	if _, err := sync.Sync(ctx, src); err == nil || !strings.Contains(err.Error(), "private") {
		t.Errorf("without a token: %v", err)
	}
}

// Two hosts that share nothing but Redis, with different files: one leads,
// both serve what it published, with one key.
func TestRuleHubOverRedis(t *testing.T) {
	addr := os.Getenv("TEMPEH_TEST_REDIS")
	if addr == "" {
		t.Skip("TEMPEH_TEST_REDIS is not set (redis://host:6379)")
	}
	b := make([]byte, 4)
	rand.Read(b)
	prefix := "test-" + hex.EncodeToString(b)
	var hosts []*hubWorker
	for _, n := range []string{"a", "b"} {
		cl, err := cluster.New(cluster.Options{Redis: redis.Options{URL: addr}, Prefix: prefix, Node: n, Sync: 200 * time.Millisecond, Version: "test"}, nil)
		if err != nil || !cl.Up() {
			t.Fatal("redis is down", err)
		}
		hosts = append(hosts, newHubWorker(t, hubDir(t), hubOn, cl))
	}
	a, c := hosts[0], hosts[1]
	os.WriteFile(filepath.Join(c.dir, "rules", "shop.yaml"), []byte("rules:\n"+pathRule("cart", "/other")), 0o644)
	a.look()
	c.secrets.Refresh()
	c.look()
	a.look()
	c.look()
	if a.number() == 0 || a.number() != c.number() || strings.Contains(string(c.Release().Data), "/other") {
		t.Fatalf("releases %d and %d", a.number(), c.number())
	}
	ka, _ := a.Key()
	if kc, err := c.Key(); err != nil || ka != kc {
		t.Errorf("keys %q and %q, %v", ka, kc, err)
	}
	n, token, err := c.nodes.Add("office", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := a.nodes.Match(token, time.Now()); !ok {
		t.Error("a node made on the other host, asked for a moment later")
	}
	a.nodes.Remove(n.ID)
	c.nodes.Refresh()
	if _, ok := c.nodes.Match(token, time.Now()); ok {
		t.Error("removed on the other host, its token still counts")
	}
}
