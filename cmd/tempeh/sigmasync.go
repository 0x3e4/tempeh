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
	"sort"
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
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/sigma"
	"github.com/0x3e4/tempeh/internal/state"
)

// sigmaSyncer keeps the SigmaHQ rules in sigma.sync.dir current for every
// worker sharing the directory. Whichever worker is due first downloads
// them under a lock, checks that they load and points "current" at the new
// set; the others reload when that file changes. With cluster.redis the
// lock and the state are in Redis, and the worker that downloaded
// publishes the set there for the others (sigmaFollower).
//
//	dir/current           name of the rule set in use
//	dir/state.json        last check, by any worker
//	dir/20261027T101500Z/ a rule set (the current one and the one before)
type sigmaSyncer struct {
	cfg    func() *config.Config
	rules  func() *engine.RuleSet
	modes  *state.RuleModes
	reload func() (*config.Diagnostics, error)
	notify *notify.Notifier
	log    *slog.Logger
	client *http.Client
	cl     *cluster.Cluster // nil: the workers share the directory
	mu     sync.Mutex       // one sync at a time in this process
}

type syncState struct {
	Version string    `json:"version"`
	Rules   int       `json:"rules"`
	Digest  string    `json:"digest"`
	ETag    string    `json:"etag,omitempty"`
	Checked time.Time `json:"checked"`
	Next    time.Time `json:"next"`
	Error   string    `json:"error,omitempty"`
}

const syncStateFile = "state.json"

func readSyncState(dir string) syncState {
	var st syncState
	if data, err := os.ReadFile(filepath.Join(dir, syncStateFile)); err == nil {
		_ = json.Unmarshal(data, &st)
	}
	return st
}

func (st syncState) api() *api.SigmaSync {
	return &api.SigmaSync{Version: st.Version, Rules: st.Rules, Checked: st.Checked, Next: st.Next, Error: st.Error}
}

// Status implements api.SigmaSyncer.
func (s *sigmaSyncer) Status() *api.SigmaSync {
	dir := s.cfg().Sigma.Sync.Dir
	if dir == "" {
		return nil
	}
	return s.readState(dir).api()
}

// readState is the last check by any worker.
func (s *sigmaSyncer) readState(dir string) syncState {
	if s.cl == nil {
		return readSyncState(dir)
	}
	var st syncState
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if data, err := s.cl.Get(ctx, sigmaStateKey); err == nil && data != "" {
		_ = json.Unmarshal([]byte(data), &st)
	}
	return st
}

func (s *sigmaSyncer) writeState(dir string, data []byte) error {
	if s.cl == nil {
		return state.WriteFileAtomic(filepath.Join(dir, syncStateFile), data, 0o640)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.cl.Put(ctx, sigmaStateKey, string(data))
}

// lock keeps the other workers from syncing at the same time, waiting up
// to wait for one that is.
func (s *sigmaSyncer) lock(dir string, wait time.Duration) (func(), error) {
	if s.cl == nil {
		return flock.TryLock(filepath.Join(dir, ".lock"), wait)
	}
	deadline := time.Now().Add(wait)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		unlock, err := s.cl.Lock(ctx, "sigma-sync", 15*time.Minute)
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

// Sync implements api.SigmaSyncer: a check now, whenever the last was.
func (s *sigmaSyncer) Sync(ctx context.Context) (*api.SigmaSync, error) {
	return s.sync(ctx, true)
}

// run checks whenever sigma.sync.every has passed since the last check by
// any worker.
func (s *sigmaSyncer) run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	lastErr := ""
	for {
		if s.cfg().Sigma.Sync.Every > 0 {
			_, err := s.sync(ctx, false)
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			if msg != "" && msg != lastErr && ctx.Err() == nil {
				s.log.Error("sigma sync failed, the current rules stay", "err", err)
			}
			lastErr = msg
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sync checks for new rules if due (or forced). It returns nil, nil when
// there was nothing to do.
func (s *sigmaSyncer) sync(ctx context.Context, force bool) (*api.SigmaSync, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.cfg()
	sc := cfg.Sigma.Sync
	if sc.Dir == "" {
		return nil, errors.New("sigma.sync.dir is not set")
	}
	if err := os.MkdirAll(sc.Dir, 0o750); err != nil {
		return nil, err
	}
	start := time.Now()
	if !force && start.Before(s.readState(sc.Dir).Next) {
		return nil, nil
	}
	wait := time.Duration(0)
	if force {
		wait = 5 * time.Minute // another worker's download
	}
	unlock, err := s.lock(sc.Dir, wait)
	if errors.Is(err, flock.ErrLocked) && !force {
		return nil, nil // another worker is at it
	}
	if err != nil {
		return nil, err
	}
	defer unlock()
	st := s.readState(sc.Dir)
	if st.Checked.After(start) || (!force && time.Now().Before(st.Next)) {
		return st.api(), nil // another worker just checked
	}

	res, err := s.fetch(ctx, cfg, &st, force)
	now := time.Now()
	st.Checked, st.Error = now, ""
	if sc.Every > 0 {
		st.Next = now.Add(sc.Every)
	}
	if err != nil {
		st.Error = err.Error()
		if sc.Every > 0 {
			st.Next = now.Add(min(sc.Every, 15*time.Minute))
		}
	}
	data, _ := json.MarshalIndent(st, "", "  ")
	if werr := s.writeState(sc.Dir, data); werr != nil && err == nil {
		err = werr
	}
	if err != nil {
		return nil, err
	}
	out := st.api()
	out.Changed, out.New, out.Updated, out.Removed, out.NewMode = res.Changed, res.New, res.Updated, res.Removed, res.NewMode
	out.Refused = res.Refused
	return out, nil
}

// localSigma returns the running Sigma rules that are not SigmaHQ's, by
// id: a rule of the synced set, of the sync directory or of a "sigmahq"
// directory (the image's copy) is SigmaHQ's; an uploaded one outranks the
// sync anyway. The rest are the operator's and tempeh's own.
func (s *sigmaSyncer) localSigma(cfg *config.Config, prev string) map[string]string {
	inside := func(file, dir string) bool {
		return dir != "" && strings.HasPrefix(file, filepath.Clean(dir)+string(filepath.Separator))
	}
	local := map[string]string{}
	for _, r := range s.rules().Rules {
		m := r.Meta()
		if m.Source != "sigma" || m.File == "" || inside(m.File, prev) || inside(m.File, cfg.Sigma.Sync.Dir) ||
			inside(m.File, cfg.Sigma.CustomDir) || slices.Contains(strings.Split(filepath.ToSlash(m.File), "/"), "sigmahq") {
			continue
		}
		local[m.ID] = m.File
	}
	return local
}

// fetch downloads the rules, checks that they load and switches over.
func (s *sigmaSyncer) fetch(ctx context.Context, cfg *config.Config, st *syncState, force bool) (*api.SigmaSync, error) {
	sc := cfg.Sigma.Sync
	prev := cfg.SyncedSigma()
	tmp, err := os.MkdirTemp(sc.Dir, ".download-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp) // gone already after the switch
	etag := st.ETag
	if prev == "" {
		etag = ""
	}
	f, err := sigma.Download(ctx, s.client, sc.URL, etag, tmp)
	if errors.Is(err, sigma.ErrNotModified) {
		return &api.SigmaSync{}, nil
	}
	if err != nil {
		return nil, err
	}
	if prev != "" && f.Digest == st.Digest {
		st.ETag = f.ETag
		return &api.SigmaSync{}, nil
	}

	files, _ := policy.Expand([]string{tmp})
	rep := sigma.Load(files, cfg.Sigma.Options)
	// A downloaded rule with the id of a local one would outrank it (the
	// synced set loads above sigma.paths), and a skipped one (deprecated)
	// would take its id away: the archive is not signed, and the ids of
	// tempeh's own rules are public. Such files are left out.
	local := s.localSigma(cfg, prev)
	drop := map[string]bool{}
	var refused []string
	for _, r := range rep.Loaded {
		if m := r.Meta(); local[m.ID] != "" {
			drop[m.File] = true
			refused = append(refused, m.ID)
		}
	}
	for _, is := range rep.Skipped {
		if is.ID != "" && local[is.ID] != "" {
			drop[is.File] = true
			refused = append(refused, is.ID)
		}
	}
	if len(drop) > 0 {
		var keep []string
		for _, f := range files {
			if drop[f] {
				_ = os.Remove(f)
			} else {
				keep = append(keep, f)
			}
		}
		files = keep
		rep = sigma.Load(files, cfg.Sigma.Options)
		sort.Strings(refused)
		s.log.Warn("sigma rules left out of the sync: their id is a local rule's", "ids", strings.Join(refused, ","))
	}
	loaded := len(rep.Loaded)
	switch {
	case loaded == 0:
		return nil, fmt.Errorf("none of the %d downloaded rules loads", f.Rules)
	case prev != "" && loaded < st.Rules/2:
		return nil, fmt.Errorf("only %d downloaded rules load, %d did before", loaded, st.Rules)
	}

	// New and removed, compared with the rules running now: the image's
	// before the first sync, the previous set's after.
	ids := map[string]bool{}
	for _, r := range rep.Loaded {
		ids[r.Meta().ID] = true
	}
	running := map[string]string{} // id: its file
	unchosen := map[string]bool{}  // the image's SigmaHQ copies, in shadow for that
	res := api.SigmaSync{Refused: refused}
	custom := cfg.Sigma.CustomDir
	for _, r := range s.rules().Rules {
		m := r.Meta()
		if prev == "" && m.Mode != engine.ModeEnforce && slices.Contains(strings.Split(filepath.ToSlash(m.File), "/"), "sigmahq") {
			// The image's SigmaHQ copy, in shadow since it came with the
			// image unreviewed (config.shadowImageSigmaHQ): nobody chose
			// it, so the first sync brings it as untried even unchanged.
			unchosen[m.ID] = true
		}
		if custom != "" && strings.HasPrefix(m.File, filepath.Clean(custom)+string(filepath.Separator)) {
			running[m.ID] = "" // an upload outranks the sync: a new copy changes nothing
		} else {
			running[m.ID] = m.File
		}
		if prev != "" && strings.HasPrefix(m.File, prev+string(filepath.Separator)) && !ids[m.ID] {
			res.Removed = append(res.Removed, m.ID)
		}
	}
	titles := map[string]string{}
	for _, r := range rep.Loaded {
		m := r.Meta()
		file, ok := running[m.ID]
		switch {
		case !ok:
			res.New = append(res.New, m.ID)
		case file != "" && changedFile(file, m.File):
			// The same id, other content: as untried as a new rule. A
			// rule that only scored before could now block everyone.
			res.Updated = append(res.Updated, m.ID)
		case unchosen[m.ID]:
			res.New = append(res.New, m.ID)
		default:
			continue
		}
		titles[m.ID] = m.Title
	}
	sort.Strings(res.New)
	sort.Strings(res.Updated)
	sort.Strings(res.Removed)
	if untried := append(slices.Clone(res.New), res.Updated...); sc.NewRules == "shadow" && len(untried) > 0 {
		// Before the switch, so no worker ever enforces them.
		res.NewMode = string(engine.ModeShadow)
		overrides := s.modes.All()
		changed := map[string]bool{}
		for _, id := range res.Updated {
			changed[id] = true
		}
		for _, id := range untried {
			// An enforce someone chose was for the old content. Off and
			// shadow stay: they are stricter than trying the new one.
			if m, set := overrides[id]; !set || changed[id] && m == engine.ModeEnforce {
				if err := s.modes.Set(id, engine.ModeShadow); err != nil {
					return nil, err
				}
			}
		}
	}

	version := time.Now().UTC().Format("20060102T150405Z")
	for i := 2; ; i++ {
		if _, err := os.Stat(filepath.Join(sc.Dir, version)); errors.Is(err, os.ErrNotExist) {
			break
		}
		version = fmt.Sprintf("%s-%d", strings.SplitN(version, "-", 2)[0], i)
	}
	if err := os.Rename(tmp, filepath.Join(sc.Dir, version)); err != nil {
		return nil, err
	}
	if err := state.WriteFileAtomic(filepath.Join(sc.Dir, config.SyncedSigmaPointer), []byte(version+"\n"), 0o640); err != nil {
		return nil, err
	}
	st.Version, st.Rules, st.Digest, st.ETag = version, loaded, f.Digest, f.ETag
	res.Changed = true
	pruneSigmaSets(sc.Dir, version, filepath.Base(prev), s.log)
	if s.cl != nil {
		if err := publishSigmaSet(s.cl, sc.Dir, version); err != nil {
			s.log.Error("sigma rules not published to the other workers", "version", version, "err", err)
		}
	}

	attrs := []any{"version", version, "rules", loaded, "new", len(res.New), "updated", len(res.Updated), "removed", len(res.Removed), "new_mode", res.NewMode}
	if !force {
		// A sync someone asked for is in the audit log as their request;
		// the scheduled one changes the rules in effect by itself.
		attrs = append([]any{logship.StreamKey, logship.StreamAudit}, attrs...)
	}
	s.log.Info("sigma rules synced", attrs...)
	if _, err := s.reload(); err != nil {
		s.log.Error("reload after the sigma sync failed", "err", err)
	}
	if len(res.New)+len(res.Updated)+len(res.Removed)+len(res.Refused) > 0 {
		title := fmt.Sprintf("Sigma rules: %d new, %d changed, %d removed", len(res.New), len(res.Updated), len(res.Removed))
		if len(res.Refused) > 0 {
			title += fmt.Sprintf("; %d left out, their id is a local rule's", len(res.Refused))
		}
		if res.NewMode != "" && len(res.New)+len(res.Updated) > 0 {
			title += "; new and changed ones in shadow mode"
		}
		var lines []string
		list := func(what string, ids []string) {
			for i, id := range ids {
				if i == 10 {
					lines = append(lines, fmt.Sprintf("and %d more %s: tempeh ctl rules -source sigma", len(ids)-10, what))
					return
				}
				line := what + " " + notify.Untrusted(id, 64)
				if t := titles[id]; t != "" {
					line += ": " + notify.Untrusted(t, 80)
				}
				lines = append(lines, line)
			}
		}
		list("new", res.New)
		list("changed", res.Updated)
		list("removed", res.Removed)
		list("left out (a local rule's id)", res.Refused)
		if res.NewMode != "" {
			lines = append(lines, "watch: tempeh ctl events -rule <id>; enforce: tempeh ctl rule <id> -mode enforce")
		}
		s.notify.Notify(notify.Event{Kind: notify.SigmaSync, Severity: notify.Info, Title: title, Lines: lines})
	}
	return &res, nil
}

// changedFile reports whether two rule files differ. One that can't be
// read counts as changed: that errs on the side of shadow mode.
func changedFile(old, now string) bool {
	a, err := os.ReadFile(old)
	if err != nil {
		return true
	}
	b, err := os.ReadFile(now)
	return err != nil || !bytes.Equal(a, b)
}

// pruneSigmaSets removes rule sets other than the current and the
// previous one (a worker may still be reading it), and downloads left
// behind by a crash.
func pruneSigmaSets(dir, current, previous string, log *slog.Logger) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || name == current || name == previous {
			continue
		}
		stale := strings.HasPrefix(name, ".download-")
		if info, err := e.Info(); stale && (err != nil || time.Since(info.ModTime()) < time.Hour) {
			continue
		}
		if stale || (len(name) > 0 && name[0] >= '0' && name[0] <= '9') {
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				log.Warn("old sigma rule set not removed", "dir", name, "err", err)
			}
		}
	}
}
