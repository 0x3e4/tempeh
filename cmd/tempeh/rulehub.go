package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/flock"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
)

// ruleHub publishes this machine's own rules to its nodes (rule_hub): one
// worker looks at the policy files, signs a new release when they, or the
// modes the rules run in, changed, and keeps it where the others find it;
// each worker serves it. Without Redis the lead is a lock on a file next to
// the bans, held for as long as the process lives. With it, it is a lease:
// hosts whose policy files differ would publish in turns otherwise.
type ruleHub struct {
	cfg     func() *config.Config
	rules   func() *engine.RuleSet
	secrets *state.Secrets
	nodes   *state.HubNodes
	inbox   *state.HubInbox
	sent    rulesource.Proposals
	notify  *notify.Notifier // nil: no alerts
	log     *slog.Logger
	cl      *cluster.Cluster // nil: the workers share the directory
	version string

	// hold: with Redis, the rules added on another host are not here yet,
	// and what is published now would be without them.
	hold atomic.Bool
	now  atomic.Pointer[hubRelease]
	wake chan struct{}
	mu   sync.Mutex // one look at a time
	lead func()     // lets go of the file's lock; nil: another process has it
	last string     // the error logged last
}

// hubFile is what is published, as the workers pass it on.
type hubFile struct {
	File  string `json:"file"`
	Error string `json:"error,omitempty"` // why the rules now are not in it
}

type hubRelease struct {
	edge.HubRelease
	created time.Time
	packs   []api.RuleHubPack
	err     string
	raw     string // of the hubFile it was read from
	key     string // the public key it is signed with
	rel     *rulesource.Release
}

const (
	hubKey     = "rules:hub"
	hubLeadKey = "rules:hub:lead"
	hubLook    = 30 * time.Second
	hubLease   = 2 * time.Minute
)

func (h *ruleHub) file(name string) string { return stateFile(h.cfg(), name) }

// Serves implements edge.RuleHub.
func (h *ruleHub) Serves(host string) bool {
	hub := h.cfg().RuleHub
	return hub.On() && host == stats.Host(hub.Host)
}

// Nodes implements edge.RuleHub.
func (h *ruleHub) Nodes() *state.HubNodes { return h.nodes }

// Inbox implements api.RuleHubber.
func (h *ruleHub) Inbox() *state.HubInbox { return h.inbox }

// Takes implements edge.RuleHub.
func (h *ruleHub) Takes() bool { hub := h.cfg().RuleHub; return hub.On() && hub.Inbox }

// Take implements edge.RuleHub: it checks a rule a node sent and lets it
// wait for a person. One that runs here already is taken.
func (h *ruleHub) Take(node state.HubNode, p rulesource.Proposal) (rulesource.Answer, int, error) {
	spec, err := h.sent.Read(p.Rule)
	if err == nil {
		err = rulesource.CheckNote(p.Note)
	}
	if err != nil {
		return rulesource.Answer{}, http.StatusUnprocessableEntity, err
	}
	now := time.Now().UTC()
	sent := state.HubProposal{Node: node.ID, Name: node.Name, Rule: spec.ID, Title: spec.Title,
		YAML: p.Rule, Hash: rulesource.TextHash(p.Rule), Note: p.Note}
	put := h.inbox.Put
	here, herr := rulesource.OwnRule(h.rules().Files, spec.ID)
	runs := herr == nil && rulesource.SameRule(here, p.Rule)
	if runs {
		put = h.inbox.PutTaken // in place of a version that waits
	}
	e, news, err := put(sent, now)
	switch {
	case errors.Is(err, state.ErrHubNodeFull), errors.Is(err, state.ErrHubInboxFull):
		return rulesource.Answer{}, http.StatusConflict, err
	case err != nil:
		h.log.Error("a rule a node sent is not kept", "node", node.Name, "rule", spec.ID, "err", err)
		return rulesource.Answer{}, http.StatusServiceUnavailable, errors.New("not kept: try again later")
	}
	if runs {
		return answerOf(e), 0, nil
	}
	if e.At.Equal(now) { // not the one that waits already
		h.log.Info("a node sent a rule: it waits for someone to take it", logship.StreamKey, logship.StreamAudit,
			"node", node.Name, "node_id", node.ID, "rule", spec.ID, "hash", e.Hash)
	}
	if news && h.notify != nil {
		lines := []string{notify.Untrusted(spec.ID, 128)}
		if spec.Title != "" {
			lines[0] += ": " + notify.Untrusted(spec.Title, 80)
		}
		if p.Note != "" {
			lines = append(lines, notify.Untrusted(p.Note, 200))
		}
		h.notify.Notify(notify.Event{Kind: notify.RuleSource, Severity: notify.Info, Title: "The node " + node.Name + " sent a rule: it waits for you",
			Lines: append(lines, "take or reject it: the dashboard's rules page, or tempeh ctl rule-hub")})
	}
	return answerOf(e), 0, nil
}

// Sent implements edge.RuleHub.
func (h *ruleHub) Sent(node string) []rulesource.Answer {
	out := []rulesource.Answer{}
	for _, p := range h.inbox.Of(node) {
		out = append(out, answerOf(p))
	}
	return out
}

func answerOf(p state.HubProposal) rulesource.Answer {
	a := rulesource.Answer{Rule: p.Rule, Hash: p.Hash, State: p.State, At: p.At, Note: p.Why}
	if !p.Decided.IsZero() {
		a.At = p.Decided
	}
	return a
}

// Release implements edge.RuleHub.
func (h *ruleHub) Release() *edge.HubRelease {
	if r := h.now.Load(); r != nil && r.rel != nil {
		return &r.HubRelease
	}
	return nil
}

// Published implements api.RuleHubber.
func (h *ruleHub) Published() api.RuleHubRelease {
	r := h.now.Load()
	if r == nil {
		return api.RuleHubRelease{}
	}
	return api.RuleHubRelease{Number: r.Number, Created: r.created, Packs: r.packs, Error: r.err}
}

// Look implements api.RuleHubber: the rules, or what is shared of them,
// changed.
func (h *ruleHub) Look() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// Key implements api.RuleHubber: the public key the nodes check with. The
// private one is made when it is first needed.
func (h *ruleHub) Key() (string, error) {
	k, err := h.private()
	if err != nil {
		return "", err
	}
	return rulesource.KeyText(k.Public().(ed25519.PublicKey)), nil
}

func (h *ruleHub) private() (ed25519.PrivateKey, error) {
	read := func() (ed25519.PrivateKey, error) {
		v := h.secrets.Values()[state.SecretRuleHub]
		if v == "" {
			return nil, nil
		}
		seed, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("the hub's key (rule_hub.key among the secrets) does not read")
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if k, err := read(); k != nil || err != nil {
		return k, err
	}
	// One worker makes it, and what another made meanwhile counts: nodes
	// hold on to the key they were given.
	unlock, err := h.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := h.secrets.Refresh(); err != nil {
		return nil, err
	}
	if k, err := read(); k != nil || err != nil {
		return k, err
	}
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := h.secrets.Set(state.SecretRuleHub, base64.StdEncoding.EncodeToString(k.Seed()), "tempeh"); err != nil {
		return nil, err
	}
	h.log.Info("the hub's key was made: its nodes check the rules with it", logship.StreamKey, logship.StreamAudit,
		"key", rulesource.KeyText(k.Public().(ed25519.PublicKey)))
	return k, nil
}

func (h *ruleHub) lock() (func(), error) {
	if h.cl == nil {
		return flock.TryLock(h.file("rule-hub.lock"), 10*time.Second)
	}
	return workerLock(h.cl, "rule-hub", "", 10*time.Second)
}

// run keeps what is published current until ctx ends.
func (h *ruleHub) run(ctx context.Context) {
	t := time.NewTicker(hubLook)
	defer t.Stop()
	for {
		h.look()
		select {
		case <-ctx.Done():
			return
		case <-h.wake:
		case <-t.C:
		}
	}
}

// look takes up what is published and, on the worker that leads, publishes
// what changed.
func (h *ruleHub) look() {
	if !h.cfg().RuleHub.On() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	err := h.take()
	if err == nil && !h.hold.Load() && h.leads() {
		err = h.publish()
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != h.last {
		h.log.Error("the rules are not published anew, the nodes keep what they have", "err", err)
	}
	h.last = msg
}

// leads reports whether this worker is the one that publishes.
func (h *ruleHub) leads() bool {
	if h.cl == nil {
		if h.lead == nil {
			// Never let go of: another worker takes over when this process
			// is gone.
			if unlock, err := flock.TryLock(h.file("rule-hub-lead.lock"), 0); err == nil {
				h.lead = unlock
			}
		}
		return h.lead != nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	who, err := h.cl.PutNew(ctx, hubLeadKey, h.cl.Instance(), hubLease)
	if err != nil || who != h.cl.Instance() {
		return false
	}
	return h.cl.PutFor(ctx, hubLeadKey, who, hubLease) == nil
}

// take reads what is published, by whichever worker.
func (h *ruleHub) take() error {
	var raw string
	if h.cl == nil {
		b, err := os.ReadFile(h.file("rule-hub.json"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		raw = string(b)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), sourceTimeout)
		defer cancel()
		v, err := h.cl.Get(ctx, hubKey)
		if err != nil {
			return err
		}
		raw = v
	}
	key := ""
	if raw != "" && h.secrets.Values()[state.SecretRuleHub] == "" {
		// Another worker made the key a moment ago.
		if err := h.secrets.Refresh(); err != nil {
			return err
		}
	}
	if h.secrets.Values()[state.SecretRuleHub] != "" {
		var err error
		if key, err = h.Key(); err != nil {
			return err
		}
	}
	if now := h.now.Load(); now != nil && now.raw == raw && now.key == key {
		return nil
	}
	h.now.Store(openHub(raw, key))
	return nil
}

// openHub reads what is published. A file signed with another key (the
// secrets were lost, or put back) is none: the nodes would refuse it.
func openHub(raw, key string) *hubRelease {
	r := &hubRelease{raw: raw, key: key, packs: []api.RuleHubPack{}}
	var f hubFile
	if raw == "" || json.Unmarshal([]byte(raw), &f) != nil {
		return r
	}
	r.err = f.Error
	rel, _, err := rulesource.Open([]byte(f.File), []string{key})
	if err != nil {
		return r
	}
	sum := sha256.Sum256([]byte(f.File))
	r.HubRelease = edge.HubRelease{Data: []byte(f.File), Tag: `"` + hex.EncodeToString(sum[:12]) + `"`, Number: rel.Sequence}
	r.rel, r.created = rel, rel.Created
	for _, p := range rel.Packs {
		r.packs = append(r.packs, api.RuleHubPack{Name: p.Name, Rules: rulesource.PackRules(p)})
	}
	return r
}

// publish signs a new release when the rules, their modes or what is
// shared of them changed. When they cannot be published, what is stays, and
// says why.
func (h *ruleHub) publish() error {
	key, err := h.private()
	if err != nil {
		return err
	}
	now := h.now.Load()
	pub := rulesource.KeyText(key.Public().(ed25519.PublicKey))
	if now == nil || now.key != pub { // just made
		now = openHub("", pub)
	}
	var f hubFile
	_ = json.Unmarshal([]byte(now.raw), &f)
	rel, err := h.next(now.rel)
	if err == nil && rel != now.rel {
		var data []byte
		if data, err = rulesource.Sign(rel, key); err == nil && len(data) > rulesource.MaxFile {
			err = fmt.Errorf("the rules shared are larger than %d MB: a node would refuse them", rulesource.MaxFile>>20)
		}
		if err == nil {
			f.File = string(data)
		}
	}
	f.Error = ""
	if err != nil {
		f.Error = err.Error()
	}
	b, merr := json.Marshal(f)
	if merr != nil {
		return merr
	}
	if string(b) == now.raw {
		return err
	}
	if werr := h.write(b); werr != nil {
		return werr
	}
	next := openHub(string(b), pub)
	h.now.Store(next)
	if err == nil && next.Number != now.Number {
		h.log.Info("rules published to the hub's nodes", logship.StreamKey, logship.StreamAudit, "release", next.Number, "packs", next.packs)
	}
	return err
}

func (h *ruleHub) write(b []byte) error {
	if h.cl == nil {
		return state.WriteFileAtomic(h.file("rule-hub.json"), b, 0o640)
	}
	ctx, cancel := context.WithTimeout(context.Background(), sourceTimeout)
	defer cancel()
	return h.cl.Put(ctx, hubKey, string(b))
}

// next is the release of what this machine runs: prev, when that holds it.
// Files and modes are of one rule set, not read anew: a rule just added is
// written before its shadow mode is, and a file being edited, or gone for a
// moment, is not what runs.
func (h *ruleHub) next(prev *rulesource.Release) (*rulesource.Release, error) {
	rs := h.rules()
	if rs.FilesErr != nil {
		return nil, fmt.Errorf("the policy files did not all load: %w", rs.FilesErr)
	}
	modes := map[string]engine.Mode{}
	for _, r := range rs.Rules {
		if m := r.Meta(); m.Origin == "" {
			modes[m.ID] = m.Mode
		}
	}
	packs, err := rulesource.HubPacks(rs.Files, func(id string) engine.Mode { return modes[id] })
	if err != nil {
		return nil, err
	}
	return rulesource.NextHub(prev, h.cfg().RuleHub, packs, h.version, time.Now())
}

// mirrored notes a pass that brought the rules added on other hosts here,
// and whether it changed any. The hold ends once such rules are loaded too:
// was is the rule set from before them, and the one to pass next time.
func (h *ruleHub) mirrored(changed bool, was *engine.RuleSet) *engine.RuleSet {
	now := h.rules()
	switch {
	case !h.hold.Load():
		return nil
	case changed && was == nil:
		return now
	case changed || was == now:
		return was // not reloaded since
	}
	h.hold.Store(false)
	h.Look()
	return nil
}
