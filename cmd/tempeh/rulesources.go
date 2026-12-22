package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/flock"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

// sourceSyncer takes the rules of rule_sources: whichever worker is due
// first looks at a source under a lock, plans what its release brings
// (rulesource.Plan) and writes it into rule_sources.dir; the others reload
// when that file changes. With cluster.redis the lock and what the sources
// brought are in Redis, and each worker mirrors it into its own directory.
type sourceSyncer struct {
	cfg    func() *config.Config
	rules  func() *engine.RuleSet
	reload func() (*config.Diagnostics, error)
	notify *notify.Notifier
	log    *slog.Logger
	client *http.Client
	cl     *cluster.Cluster // nil: the workers share the directory
	// secrets holds the tokens of private sources.
	secrets func() map[string]string
	mu      sync.Mutex // one at a time in this process
}

const (
	sourceSetName   = "rules:sources"
	sourceStatusKey = "rules:sources:status:"
	sourceTimeout   = 30 * time.Second
)

// sourceStatus is the last look at a source, by any worker.
type sourceStatus struct {
	// Of names the source's address and key: an ETag of another one says
	// nothing.
	Of      string    `json:"of"`
	ETag    string    `json:"etag,omitempty"`
	Checked time.Time `json:"checked"`
	Next    time.Time `json:"next,omitzero"`
	Error   string    `json:"error,omitempty"`
}

func sourceOf(src rulesource.Source) string { return src.URL + " " + src.Key }

func (s *sourceSyncer) statusFile(name string) string {
	return filepath.Join(s.cfg().RuleSourcesDir(), name+".status.json")
}

func (s *sourceSyncer) readStatus(src rulesource.Source) sourceStatus {
	var data []byte
	if s.cl == nil {
		data, _ = os.ReadFile(s.statusFile(src.Name))
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		v, _ := s.cl.Get(ctx, sourceStatusKey+src.Name)
		data = []byte(v)
	}
	var st sourceStatus
	if json.Unmarshal(data, &st) != nil || st.Of != sourceOf(src) {
		return sourceStatus{Of: sourceOf(src)}
	}
	return st
}

func (s *sourceSyncer) writeStatus(src rulesource.Source, st sourceStatus) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if s.cl == nil {
		return state.WriteFileAtomic(s.statusFile(src.Name), data, 0o640)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.cl.Put(ctx, sourceStatusKey+src.Name, string(data))
}

// Checked implements api.RuleSourcer.
func (s *sourceSyncer) Checked(src rulesource.Source) api.RuleSourceCheck {
	st := s.readStatus(src)
	return api.RuleSourceCheck{Checked: st.Checked, Next: st.Next, Error: st.Error}
}

// read is what the source brought, as all workers have it.
func (s *sourceSyncer) read(name string) (*rulesource.State, error) {
	if s.cl == nil {
		return rulesource.ReadState(s.cfg().RuleSourcesDir(), name)
	}
	fields, _, err := s.cl.Set(sourceSetName).Within(sourceTimeout).Load()
	if err != nil {
		return nil, err
	}
	if fields[name] == "" {
		// Redis is empty, or lost its data: what is here counts, or the
		// rules someone enforced would come back as new ones.
		return rulesource.ReadState(s.cfg().RuleSourcesDir(), name)
	}
	return rulesource.DecodeState([]byte(fields[name]))
}

// write puts st into effect: into the file the rules are loaded from, and
// before that to the other workers.
func (s *sourceSyncer) write(name string, data []byte) error {
	if s.cl != nil {
		if err := s.cl.Set(sourceSetName).Within(sourceTimeout).Put(name, string(data)); err != nil {
			return err
		}
	}
	return state.WriteFileAtomic(rulesource.StateFile(s.cfg().RuleSourcesDir(), name), data, 0o640)
}

// running is what runs under each id now.
func (s *sourceSyncer) running() map[string]rulesource.Running {
	out := map[string]rulesource.Running{}
	for _, r := range s.rules().Rules {
		m := r.Meta()
		if _, twice := out[m.ID]; !twice {
			out[m.ID] = rulesource.Running{Mode: m.Mode, Local: m.Origin == ""}
		}
	}
	// One that stands back for its twin here is as enforced as it will be
	// once that is deleted: a change to it waits.
	for id, m := range s.rules().StoodBack {
		out[id] = rulesource.Running{Mode: m}
	}
	return out
}

func (s *sourceSyncer) lock(wait time.Duration) (func(), error) {
	dir := s.cfg().RuleSourcesDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return workerLock(s.cl, "rule-sources", dir, wait)
}

// run looks at every source once rule_sources.every has passed since the
// last look by any worker, and plans again when its settings changed.
func (s *sourceSyncer) run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	lastErr := map[string]string{}
	for {
		for _, src := range s.cfg().RuleSources.Sources {
			_, err := s.sync(ctx, src, false)
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			if msg != "" && msg != lastErr[src.Name] && ctx.Err() == nil {
				s.log.Error("rule source not read, the rules it brought before stay", "source", src.Name, "err", err)
			}
			lastErr[src.Name] = msg
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Sync implements api.RuleSourcer: a look now, whenever the last was.
func (s *sourceSyncer) Sync(ctx context.Context, src rulesource.Source) (*rulesource.Diff, error) {
	return s.sync(ctx, src, true)
}

// sync looks at src if due (or forced). It returns nil, nil when there was
// nothing to do.
func (s *sourceSyncer) sync(ctx context.Context, src rulesource.Source, force bool) (*rulesource.Diff, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	every := s.cfg().RuleSources.Every
	if src.Every > 0 {
		every = src.Every
	}
	start := time.Now()
	due := func(st sourceStatus) bool { return force || every > 0 && !time.Now().Before(st.Next) }
	if !due(s.readStatus(src)) {
		// Its settings, or the release came with the image since.
		if st, err := rulesource.ReadState(s.cfg().RuleSourcesDir(), src.Name); err != nil || st == nil || st.PlannedFor(src) {
			return nil, nil
		}
	}
	wait := time.Duration(0)
	if force {
		wait = 3 * time.Minute // another worker's download
	}
	unlock, err := s.lock(wait)
	if errors.Is(err, flock.ErrLocked) && !force {
		return nil, nil // another worker is at it
	}
	if err != nil {
		return nil, err
	}
	defer unlock()

	prev, err := s.read(src.Name)
	if err != nil {
		return nil, err
	}
	st := s.readStatus(src)
	rel, text, have := prev.Reopen(src)
	var ferr error
	if due(st) && !st.Checked.After(start) {
		tag := st.ETag
		if !have {
			tag = ""
		}
		var got *rulesource.Release
		var gotText string
		if src.Token, ferr = src.Bearer(s.secrets()); ferr == nil {
			got, gotText, tag, ferr = rulesource.Fetch(ctx, s.client, src, tag)
		}
		if ferr == nil {
			ferr = rulesource.Accepts(prev, src, got, gotText)
		}
		switch {
		case errors.Is(ferr, rulesource.ErrNotModified):
			ferr = nil
		case ferr == nil:
			rel, text, have = got, gotText, true
			st.ETag = tag
		}
		now := time.Now()
		st.Checked, st.Next, st.Error = now, time.Time{}, ""
		if every > 0 {
			st.Next = now.Add(every)
		}
		if ferr != nil {
			st.Error = ferr.Error()
			if every > 0 {
				st.Next = now.Add(min(every, 15*time.Minute))
			}
		}
	}
	// What became of the rules sent there, before its release is planned:
	// one taken must not run twice. A hub that does not say is asked again
	// with the next look.
	if ferr == nil && prev != nil && len(prev.Sent) > 0 {
		var said map[string]rulesource.Answer
		var aerr error
		if prev.Open() {
			if src.Token == "" {
				src.Token, _ = src.Bearer(s.secrets())
			}
			said, aerr = rulesource.AskInbox(ctx, s.client, src)
		}
		if aerr != nil {
			s.log.Warn("the hub does not say what became of the rules sent", "source", src.Name, "err", aerr)
		} else if next, changed := prev.Asked(said, s.local, time.Now()); changed {
			if err := s.keepSent(src, next); err != nil {
				return nil, err
			}
			prev = next
		}
	}
	var diff *rulesource.Diff
	if have {
		if diff, err = s.plan(src, prev, rel, text, force); err != nil {
			// Not in effect: the next look must bring it again.
			st.ETag, st.Error = "", err.Error()
		}
	}
	if werr := s.writeStatus(src, st); err == nil {
		err = werr
	}
	if ferr != nil {
		err = ferr
	}
	return diff, err
}

// local reports whether a rule of this machine's own files runs under id.
func (s *sourceSyncer) local(id string) bool {
	r, ok := s.running()[id]
	return ok && r.Local
}

// keepSent writes what is known of the rules sent, and reloads: it decides
// which of two copies of a rule runs.
func (s *sourceSyncer) keepSent(src rulesource.Source, st *rulesource.State) error {
	if err := s.noteSent(src, st); err != nil {
		return err
	}
	if _, err := s.reload(); err != nil {
		return fmt.Errorf("saved, but the reload failed: %w", err)
	}
	return nil
}

func (s *sourceSyncer) noteSent(src rulesource.Source, st *rulesource.State) error {
	data, err := st.Encode()
	if err != nil {
		return err
	}
	return s.write(src.Name, data)
}

// Send implements api.RuleSourcer: it sends a rule of this machine to a
// hub, where it waits for a person.
func (s *sourceSyncer) Send(ctx context.Context, src rulesource.Source, p rulesource.Proposal, by string) (rulesource.Sent, error) {
	var none rulesource.Sent
	spec, err := rulesource.ReadProposal(p.Rule)
	if err != nil {
		return none, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock(30 * time.Second)
	if err != nil {
		return none, err
	}
	defer unlock()
	st, err := s.read(src.Name)
	if err != nil {
		return none, err
	}
	if _, _, ok := st.Reopen(src); !ok {
		return none, errors.New("nothing came from " + src.Name + " yet: look at it first")
	}
	if src.Token, err = src.Bearer(s.secrets()); err != nil {
		return none, err
	}
	// Noted before it goes: an answer that is lost, or a browser that goes
	// away, must not leave the hub with a rule nobody here knows of.
	now := time.Now().UTC()
	sent := rulesource.Sent{Hash: rulesource.TextHash(p.Rule), At: now, By: by, State: rulesource.Waiting, Since: now}
	if err := s.noteSent(src, st.WithSent(spec.ID, sent)); err != nil {
		return none, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sourceTimeout)
	defer cancel()
	a, err := rulesource.Propose(ctx, s.client, src, p)
	if rulesource.Unsure(err) {
		return none, fmt.Errorf("%w; it may have the rule all the same: the next look at %s tells", err, src.Name)
	}
	if err != nil {
		if uerr := s.noteSent(src, st); uerr != nil {
			s.log.Warn("a rule the hub refused stays noted as sent", "source", src.Name, "rule", spec.ID, "err", uerr)
		}
		return none, err
	}
	sent.State, sent.Note = a.State, a.Note
	if err := s.keepSent(src, st.WithSent(spec.ID, sent)); err != nil {
		return none, fmt.Errorf("the hub has it, but that is not noted here: %w", err)
	}
	return sent, nil
}

// plan puts into effect what rel brings, when it brings anything.
func (s *sourceSyncer) plan(src rulesource.Source, prev *rulesource.State, rel *rulesource.Release, text string, asked bool) (*rulesource.Diff, error) {
	var before []byte
	if prev != nil {
		var err error
		if before, err = prev.Encode(); err != nil {
			return nil, err
		}
	}
	files := s.cfg().PolicyFiles()
	next, diff := rulesource.Plan(prev, src, rel, text, s.running(), rulesource.LocalCopies(src, rel, files))
	data, err := next.Encode()
	if err != nil {
		return nil, err
	}
	if bytes.Equal(before, data) {
		return diff, nil
	}
	// What is enforced decides what waits, so it must be what runs now:
	// another worker may have changed a mode, or taken a change, a moment
	// ago.
	if prev != nil {
		if err := state.WriteFileAtomic(rulesource.StateFile(s.cfg().RuleSourcesDir(), src.Name), before, 0o640); err != nil {
			return nil, err
		}
	}
	if _, err := s.reload(); err != nil {
		return nil, fmt.Errorf("the rules now running are not known, as the reload failed: %w", err)
	}
	next, diff = rulesource.Plan(prev, src, rel, text, s.running(), rulesource.LocalCopies(src, rel, files))
	if data, err = next.Encode(); err != nil {
		return nil, err
	}
	if err := s.write(src.Name, data); err != nil {
		return nil, err
	}
	attrs := []any{"source", src.Name, "release", next.Sequence, "rules", len(next.Rules), "new", len(diff.New),
		"updated", len(diff.Updated), "removed", len(diff.Removed), "waiting", len(next.Changes), "refused", len(next.Refused)}
	if !asked {
		// One someone asked for is in the audit log as their request; the
		// scheduled one changes the rules in effect by itself.
		attrs = append([]any{logship.StreamKey, logship.StreamAudit}, attrs...)
	}
	s.log.Info("rules taken from a source", attrs...)
	if _, err := s.reload(); err != nil {
		return nil, fmt.Errorf("written, but the reload failed: %w", err)
	}
	s.tell(src, next, diff)
	return diff, nil
}

// tell sends the alert for what a source brought.
func (s *sourceSyncer) tell(src rulesource.Source, st *rulesource.State, d *rulesource.Diff) {
	if !d.Any() || s.notify == nil {
		return
	}
	title := fmt.Sprintf("Rules from %s: %d new, %d changed, %d removed", src.Name, len(d.New), len(d.Updated), len(d.Removed))
	if n := len(st.Changes); n > 0 {
		title += fmt.Sprintf("; %d changes to enforced rules wait for you", n)
	}
	var lines []string
	list := func(what string, ids []string) {
		for i, id := range ids {
			if i == 10 {
				lines = append(lines, fmt.Sprintf("and %d more %s", len(ids)-10, what))
				return
			}
			line := what + " " + notify.Untrusted(id, 100)
			if t := d.Titles[id]; t != "" {
				line += ": " + notify.Untrusted(t, 80)
			}
			lines = append(lines, line)
		}
	}
	list("waiting", d.Waiting)
	list("new", d.New)
	list("changed", d.Updated)
	list("removed", d.Removed)
	if len(d.Waiting) > 0 {
		lines = append(lines, "take or keep: the dashboard's rules page, or tempeh ctl rule-sources")
	}
	if src.Trust != rulesource.TrustFull && len(d.New) > 0 {
		lines = append(lines, "new rules run in shadow until you enforce them")
	}
	s.notify.Notify(notify.Event{Kind: notify.RuleSource, Severity: notify.Info, Title: title, Lines: lines})
}

// Decide implements api.RuleSourcer: it takes the change of a rule that
// waits, or keeps the rule as it is.
func (s *sourceSyncer) Decide(src rulesource.Source, id, hash string, take bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock(30 * time.Second)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := s.read(src.Name)
	if err != nil {
		return err
	}
	if st == nil {
		return rulesource.ErrNoChange
	}
	i := slices.IndexFunc(st.Changes, func(c rulesource.Change) bool { return src.ID(c.ID) == id })
	if i < 0 {
		return rulesource.ErrNoChange
	}
	if st, err = st.Decide(st.Changes[i].ID, hash, take); err != nil {
		return err
	}
	data, err := st.Encode()
	if err != nil {
		return err
	}
	if err := s.write(src.Name, data); err != nil {
		return err
	}
	if _, err := s.reload(); err != nil {
		return fmt.Errorf("saved, but the reload failed: %w", err)
	}
	return nil
}

// workerLock keeps the other workers from doing name at the same time,
// waiting up to wait for one that is at it: a lock in Redis, or a file in
// the directory they share.
func workerLock(cl *cluster.Cluster, name, dir string, wait time.Duration) (func(), error) {
	if cl == nil {
		return flock.TryLock(filepath.Join(dir, ".lock"), wait)
	}
	deadline := time.Now().Add(wait)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		unlock, err := cl.Lock(ctx, name, 15*time.Minute)
		cancel()
		if !errors.Is(err, cluster.ErrLocked) {
			return unlock, err
		}
		if time.Now().After(deadline) {
			return nil, flock.ErrLocked
		}
		time.Sleep(time.Second)
	}
}

// sourceNames is the names of the sources, for a log line.
func sourceNames(list []rulesource.Source) string {
	names := make([]string, 0, len(list))
	for _, s := range list {
		names = append(names, s.Name)
	}
	return strings.Join(names, ",")
}
