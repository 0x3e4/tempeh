package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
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
	inbox, err := state.NewHubInbox(stateFile(cfg, "rule-hub-inbox.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cl != nil {
		for _, err := range []error{inbox.Share(cl.Set("rule_hub_inbox")), secrets.Share(cl.Set("secrets")), nodes.Share(cl.Set("rule_hub_nodes"), cl.Set("rule_hub_looks")), w.modes.Share(cl.Set("rule_modes"))} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	w.ruleHub = &ruleHub{cfg: w.conf.Load, rules: w.rs.Load, secrets: secrets, nodes: nodes, inbox: inbox, cl: cl, version: "test",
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
// flakyWire loses the answer to a rule sent, when told to.
type flakyWire struct {
	http.RoundTripper
	lose bool
}

func (w *flakyWire) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := w.RoundTripper.RoundTrip(r)
	if err == nil && w.lose && r.Method == http.MethodPost {
		resp.Body.Close()
		return nil, errors.New("connection reset")
	}
	return resp, err
}

// hubPair is a hub, and a node of it that took its rules once.
type hubPair struct {
	hub, node *hubWorker
	sync      *sourceSyncer
	src       rulesource.Source
	id, token string // the node's at the hub
	secrets   map[string]string
	wire      *flakyWire
}

func newHubPair(t *testing.T, trust string) *hubPair {
	t.Helper()
	p := &hubPair{}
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
	t.Cleanup(front.Close)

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
	p.wire = &flakyWire{RoundTripper: tr}
	client.Transport = p.wire
	node := newHubWorker(t, t.TempDir(), "rule_sources: {sources: [{name: home, url: '"+j.URL+"', key: '"+j.Key+"', trust: "+trust+", every: 5m}]}", nil)
	secrets := map[string]string{state.SecretRuleSource + "home": j.URL + " " + j.Token}
	sync := &sourceSyncer{cfg: node.conf.Load, rules: node.rs.Load, reload: func() (*config.Diagnostics, error) { node.reload(); return nil, nil },
		log: discard, client: client, secrets: func() map[string]string { return secrets }}
	src := node.conf.Load().RuleSources.Sources[0]
	p.hub, p.node, p.sync, p.src, p.id, p.token, p.secrets = hub, node, sync, src, n.ID, token, secrets
	return p
}

// mode is what a rule runs in on the node, "" for one that does not.
func (p *hubPair) mode(id string) engine.Mode {
	for _, r := range p.node.rs.Load().Rules {
		if r.Meta().ID == id {
			return r.Meta().Mode
		}
	}
	return ""
}

func (p *hubPair) look(t *testing.T) {
	t.Helper()
	p.hub.reload()
	p.hub.look()
	if _, err := p.sync.Sync(context.Background(), p.src); err != nil {
		t.Fatal(err)
	}
}

func (p *hubPair) state(t *testing.T) *rulesource.State {
	t.Helper()
	st, err := rulesource.ReadState(p.node.conf.Load().RuleSourcesDir(), "home")
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// add writes a rule added on w's dashboard, in a mode; an empty text
// removes it.
func (w *hubWorker) add(t *testing.T, id, text string, m engine.Mode) {
	t.Helper()
	f := filepath.Join(w.dir, "added", id+".yml")
	os.MkdirAll(filepath.Dir(f), 0o755)
	if text == "" {
		os.Remove(f)
	} else if err := os.WriteFile(f, []byte("rules:\n  - "+strings.ReplaceAll(strings.TrimSpace(text), "\n", "\n    ")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := w.modes.Set(id, m); err != nil {
		t.Fatal(err)
	}
	w.reload()
}

const hubTakes = "rule_hub: {inbox: true, host: " + hubTestHost + "}\n"

func lateRule(path string) string { return "id: late\nwhen: req.path == \"" + path + "\"\nscore: 40\n" }

// A rule sent never switches off what the hub's does, and never counts
// beside it.
func TestSentRuleRunsOnce(t *testing.T) {
	ctx := context.Background()
	p := newHubPair(t, "full")
	p.hub.load(t, hubTakes)
	p.look(t)
	send := func(text string) (rulesource.Sent, error) {
		return p.sync.Send(ctx, p.src, rulesource.Proposal{Rule: text}, "anna")
	}
	take := func(text string) {
		t.Helper()
		w := p.hub.inbox.Waiting()
		if len(w) != 1 || w[0].YAML != text {
			t.Fatalf("waiting: %+v", w)
		}
		if _, err := p.hub.inbox.Decide(w[0].ID, w[0].Hash, "ben", "", true, time.Now()); err != nil {
			t.Fatal(err)
		}
		p.hub.add(t, "late", text, engine.ModeEnforce)
	}
	once := func(when string) {
		t.Helper()
		if own, hubs := p.mode("late"), p.mode("home.late"); own == engine.ModeEnforce && hubs == engine.ModeEnforce || own != engine.ModeEnforce && hubs != engine.ModeEnforce {
			t.Errorf("%s: own %q, the hub's %q", when, own, hubs)
		}
	}

	// The hub enforces one; a rule of the same id is tried out here in
	// shadow and sent: the hub's goes on.
	p.hub.add(t, "late", lateRule("/hub"), engine.ModeEnforce)
	p.node.add(t, "late", lateRule("/v1"), engine.ModeShadow)
	p.look(t)
	if _, err := send(lateRule("/v1")); err != nil {
		t.Fatal(err)
	}
	p.look(t)
	once("waiting, own in shadow")
	take(lateRule("/v1"))
	p.look(t)
	once("taken, own in shadow")
	p.node.add(t, "late", lateRule("/v1"), engine.ModeEnforce)
	once("taken, own enforced")

	// A second version, rejected.
	p.node.add(t, "late", lateRule("/v2"), engine.ModeEnforce)
	if _, err := send(lateRule("/v2")); err != nil {
		t.Fatal(err)
	}
	w := p.hub.inbox.Waiting()[0]
	if _, err := p.hub.inbox.Decide(w.ID, w.Hash, "ben", "", false, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.look(t)
	if s := p.state(t).Sent["late"]; s.State != rulesource.Rejected || !s.Taken {
		t.Errorf("rejected: %+v", s)
	}
	once("a second version rejected")

	// The hub adds that version by itself. Sent again it is taken at once,
	// and the old answer does not come back.
	p.hub.add(t, "late", lateRule("/v2"), engine.ModeEnforce)
	if s, err := send(lateRule("/v2")); err != nil || s.State != rulesource.Taken {
		t.Errorf("one the hub has: %+v, %v", s, err)
	}
	if of := p.hub.inbox.Of(p.id); len(of) != 1 || of[0].State != state.HubTaken || of[0].Hash != rulesource.TextHash(lateRule("/v2")) {
		t.Errorf("at the hub: %+v", of)
	}
	p.node.add(t, "more", strings.Replace(lateRule("/more"), "id: late", "id: more", 1), engine.ModeEnforce)
	if _, err := send(strings.Replace(lateRule("/more"), "id: late", "id: more", 1)); err != nil {
		t.Fatal(err)
	}
	p.look(t)
	once("asked again")
	p.node.add(t, "late", "", "")
	once("deleted here")
}

// The hub has the rule although its answer was lost, or this machine lost
// what it knew.
func TestSentRuleAnswerLost(t *testing.T) {
	ctx := context.Background()
	p := newHubPair(t, "full")
	p.hub.load(t, hubTakes)
	p.node.add(t, "late", lateRule("/v1"), engine.ModeEnforce)
	p.look(t)
	p.wire.lose = true
	gone, cancel := context.WithCancel(ctx)
	cancel() // the browser went away
	_, err := p.sync.Send(gone, p.src, rulesource.Proposal{Rule: lateRule("/v1")}, "anna")
	if err == nil || !strings.Contains(err.Error(), "may have") || len(p.hub.inbox.Waiting()) != 1 {
		t.Fatalf("%v, %d wait", err, len(p.hub.inbox.Waiting()))
	}
	p.wire.lose = false
	if s := p.state(t).Sent["late"]; s.State != rulesource.Waiting {
		t.Errorf("noted: %+v", s)
	}
	w := p.hub.inbox.Waiting()[0]
	p.hub.inbox.Decide(w.ID, w.Hash, "ben", "", true, time.Now())
	p.hub.add(t, "late", w.YAML, engine.ModeEnforce)
	p.look(t)
	if s := p.state(t).Sent["late"]; s.State != rulesource.Taken || p.mode("home.late") != "" || p.mode("late") != engine.ModeEnforce {
		t.Errorf("%+v, the hub's in %q", s, p.mode("home.late"))
	}
	os.RemoveAll(p.node.conf.Load().RuleSourcesDir())
	p.node.reload()
	p.look(t)
	if p.state(t).Sent != nil || p.mode("home.late") != "" || p.mode("late") != engine.ModeEnforce {
		t.Errorf("restored without what was sent: %+v, the hub's in %q", p.state(t).Sent, p.mode("home.late"))
	}

	// One refused is not noted.
	p.hub.load(t, hubOn)
	p.node.add(t, "late", lateRule("/v2"), engine.ModeEnforce)
	if _, err := p.sync.Send(ctx, p.src, rulesource.Proposal{Rule: lateRule("/v2")}, "anna"); !errors.Is(err, rulesource.ErrNoInbox) || p.state(t).Sent != nil {
		t.Errorf("refused: %v, %+v", err, p.state(t).Sent)
	}
}

// A hub's rule that stands back is still one someone enforced: what the hub
// makes of it waits, and does not run once the own one goes.
func TestStoodBackChangeWaits(t *testing.T) {
	p := newHubPair(t, "review")
	p.look(t)
	if err := p.node.modes.Set("home.one", engine.ModeEnforce); err != nil {
		t.Fatal(err)
	}
	st := p.state(t)
	was := ""
	for _, r := range st.Rules {
		if r.ID == "one" {
			was = r.YAML
		}
	}
	p.node.add(t, "one", was, engine.ModeEnforce)
	if p.mode("home.one") != "" || p.node.rs.Load().StoodBack["home.one"] != engine.ModeEnforce {
		t.Fatalf("it runs in %q beside its twin", p.mode("home.one"))
	}
	p.hub.add(t, "one", "id: one\nwhen: 'true'\naction: block\n", engine.ModeEnforce)
	p.look(t)
	if st := p.state(t); len(st.Changes) != 1 || st.Changes[0].ID != "one" {
		t.Errorf("waiting: %+v", st.Changes)
	}
	p.node.add(t, "one", "", "")
	if text := p.state(t).Text(p.src, "home.one"); text != was || p.mode("home.one") != engine.ModeEnforce {
		t.Errorf("deleted here, a version nobody looked at runs in %q:\n%s", p.mode("home.one"), text)
	}
}

func TestRuleHubToNode(t *testing.T) {
	ctx := context.Background()
	p := newHubPair(t, "full")
	hub, node, sync, src, token, secrets, mode := p.hub, p.node, p.sync, p.src, p.token, p.secrets, p.mode

	d, err := sync.sync(ctx, src, false)
	if err != nil || d == nil || !slices.Equal(d.New, []string{"home.cart", "home.one"}) || mode("home.cart") != engine.ModeEnforce {
		t.Fatalf("joined: %+v, %v", d, err)
	}
	if st := sync.readStatus(src); st.Next.Sub(st.Checked) != 5*time.Minute {
		t.Errorf("the next look is in %s", st.Next.Sub(st.Checked))
	}
	if _, looks := hub.nodes.List(); looks[p.id].Release != hub.number() {
		t.Errorf("on the hub: %+v", looks)
	}
	hub.modes.Set("cart", engine.ModeOff)
	hub.reload()
	hub.look()
	if _, err := sync.Sync(ctx, src); err != nil || mode("home.cart") != engine.ModeOff {
		t.Errorf("turned off on the hub: %q, %v", mode("home.cart"), err)
	}

	// The node sends a rule of its own up. It runs nowhere else until the
	// hub takes it, and once it comes back it does not count twice here.
	own := "id: late\ntitle: From the node\nwhen: req.path == \"/late\"\nscore: 40\n"
	added := filepath.Join(node.dir, "added", "late.yml")
	os.MkdirAll(filepath.Dir(added), 0o755)
	os.WriteFile(added, []byte("rules:\n  - "+strings.ReplaceAll(strings.TrimSpace(own), "\n", "\n    ")+"\n"), 0o644)
	node.reload()
	prop := rulesource.Proposal{Rule: own, Note: "seen on Sunday"}
	if _, err := sync.Send(ctx, src, prop, "anna"); !errors.Is(err, rulesource.ErrNoInbox) {
		t.Errorf("to a hub that takes none: %v", err)
	}
	hub.load(t, strings.Replace(hubOn, "{", "{inbox: true, ", 1))
	for range 2 {
		if s, err := sync.Send(ctx, src, prop, "anna"); err != nil || s.State != rulesource.Waiting || s.By != "anna" {
			t.Fatalf("sent: %+v, %v", s, err)
		}
	}
	wait := hub.inbox.Waiting()
	if len(wait) != 1 || wait[0].YAML != own || wait[0].Name != "office" || wait[0].Note != prop.Note || wait[0].Title != "From the node" {
		t.Fatalf("at the hub: %+v", wait)
	}
	if _, err := sync.Send(ctx, src, rulesource.Proposal{Rule: strings.Replace(own, "score", "scores", 1)}, ""); err == nil {
		t.Error("sent what does not read")
	}
	sent := func() rulesource.Sent {
		st, err := rulesource.ReadState(node.conf.Load().RuleSourcesDir(), "home")
		if err != nil {
			t.Fatal(err)
		}
		return st.Sent["late"]
	}
	if _, err := sync.Sync(ctx, src); err != nil || sent().State != rulesource.Waiting || mode("home.late") != "" {
		t.Errorf("not decided yet: %+v, %v", sent(), err)
	}
	if _, err := hub.inbox.Decide(wait[0].ID, wait[0].Hash, "ben", "thanks", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	hub.modes.Set("late", engine.ModeEnforce)
	os.WriteFile(filepath.Join(hub.dir, "added", "late.yml"), []byte("rules:\n  - "+strings.ReplaceAll(strings.TrimSpace(own), "\n", "\n    ")+"\n"), 0o644)
	hub.reload()
	hub.look()
	if _, err := sync.Sync(ctx, src); err != nil || sent().State != rulesource.Taken || sent().Note != "thanks" {
		t.Errorf("taken: %+v, %v", sent(), err)
	}
	if mode("late") != engine.ModeEnforce || mode("home.late") != "" {
		t.Errorf("both run: %q and %q", mode("late"), mode("home.late"))
	}
	if s, err := sync.Send(ctx, src, prop, ""); err != nil || s.State != rulesource.Taken || len(hub.inbox.Waiting()) != 0 {
		t.Errorf("one the hub has: %+v, %v", s, err)
	}
	os.Remove(added)
	node.reload()
	if mode("late") != "" || mode("home.late") != engine.ModeEnforce {
		t.Errorf("deleted here, the hub's runs: %q and %q", mode("late"), mode("home.late"))
	}

	hub.nodes.Remove(p.id)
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
	// A rule it sent to one host waits at the other, and is decided once.
	p, _, err := a.inbox.Put(state.HubProposal{Node: n.ID, Name: n.Name, Rule: "cart", YAML: pathRule("cart", "/x"), Hash: rulesource.TextHash(pathRule("cart", "/x"))}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c.inbox.Refresh()
	if w := c.inbox.Waiting(); len(w) != 1 || w[0].Hash != p.Hash {
		t.Fatalf("waiting at the other host: %+v", w)
	}
	if _, err := c.inbox.Decide(p.ID, p.Hash, "kim", "", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.inbox.Decide(p.ID, p.Hash, "lee", "", false, time.Now()); err == nil {
		t.Error("decided again on the other host")
	}
	a.nodes.Remove(n.ID)
	c.nodes.Refresh()
	if _, ok := c.nodes.Match(token, time.Now()); ok {
		t.Error("removed on the other host, its token still counts")
	}
}
