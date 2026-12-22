package main

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/state"
)

// sharedToken is loadToken for a cluster: the value in Redis wins, so
// every worker uses the same one, and the file follows it, so `tempeh ctl`
// on this host reads the token in use. random makes one up when there is
// neither (the challenge key).
func sharedToken(cl *cluster.Cluster, name, value, file string, perm os.FileMode, random bool, log *slog.Logger) (tok string, err error) {
	defer func() {
		if err == nil {
			warnShortToken(name, file, tok, log)
		}
	}()
	if value != "" || cl == nil {
		t, err := loadToken(value, file, perm, log)
		if t == "" && err == nil && random && cl != nil {
			t = randomToken()
		}
		return t, err
	}
	tok, err = cl.Secret(name, func() (string, error) {
		t, err := loadToken("", file, perm, log)
		if t == "" && err == nil && random {
			t = randomToken()
		}
		return t, err
	})
	if err != nil || tok == "" || file == "" {
		return tok, err
	}
	if data, _ := os.ReadFile(file); strings.TrimSpace(string(data)) != tok {
		if err := state.WriteFileAtomic(file, []byte(tok+"\n"), perm); err != nil {
			return "", err
		}
		log.Info("token taken from the cluster", "file", file)
	}
	return tok, nil
}

// minToken is the shortest key or token taken without a warning: 32
// characters, 128 bits as hex. The ones tempeh makes have 48 (192 bits).
const minToken = 32

// warnShortToken warns of a key or token set by hand too short to resist
// guessing: a key signs what clients hold (clearances, sign-ins), so one
// of them is enough to try keys against it offline. Taken all the same,
// so a setup keeps running.
func warnShortToken(name, file, tok string, log *slog.Logger) {
	if tok == "" || len(tok) >= minToken {
		return
	}
	log.Warn("this key or token is short enough to be guessed: give it 32 random bytes, as openssl rand -hex 32 makes them",
		"name", name, "file", file, "length", len(tok))
}

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var uploadedRule = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// sigmaMirror makes sigma.custom_dir hold the rules uploaded on any worker,
// which the cluster keeps in a set (rule id: the rule's YAML).
type sigmaMirror struct {
	set *cluster.Set
	ver int64
	ext string // what the files end in, ".yml" if not set
}

// sync writes the set's rules to dir and removes the ones it no longer
// has. A set never written gets the rules in dir first. It reports whether
// dir changed.
func (m *sigmaMirror) sync(dir string) (bool, error) {
	if dir == "" {
		return false, nil
	}
	ext := cmp.Or(m.ext, ".yml")
	ver, err := m.set.Version()
	if err != nil || ver == m.ver && ver != 0 {
		return false, err
	}
	local := map[string]string{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ext)
		if e.Type().IsRegular() && ok && uploadedRule.MatchString(id) {
			if data, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
				local[id] = string(data)
			}
		}
	}
	if ver == 0 {
		if len(local) == 0 {
			return false, nil
		}
		var pairs []string
		for id, data := range local {
			pairs = append(pairs, id, data)
		}
		if err := m.set.Put(pairs...); err != nil {
			return false, err
		}
	}
	fields, ver, err := m.set.Load()
	if err != nil {
		return false, err
	}
	if state.StoreLost(m.ver, ver) && len(local) > 0 {
		// Redis lost its data and another worker wrote first: give it
		// the rules it lacks rather than removing them here.
		if err := m.set.Put(state.LostPairs(fields, local)...); err != nil {
			return false, err
		}
		if fields, ver, err = m.set.Load(); err != nil {
			return false, err
		}
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return false, err
	}
	changed := false
	for id, data := range fields {
		if !uploadedRule.MatchString(id) || local[id] == data {
			continue
		}
		if err := state.WriteFileAtomic(filepath.Join(dir, id+ext), []byte(data), 0o640); err != nil {
			return changed, err
		}
		changed = true
	}
	for id := range local {
		if _, ok := fields[id]; !ok {
			if err := os.Remove(filepath.Join(dir, id+ext)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return changed, err
			}
			changed = true
		}
	}
	m.ver = ver
	return changed, nil
}

// The synced SigmaHQ rules in the cluster: one worker downloads them and
// publishes the set (file path: content, and the set's name under
// setVersionField); the others write it into their sigma.sync.dir.
const (
	sigmaSetName     = "sigma:set"
	setVersionField  = "!version"
	sigmaStateKey    = "sigma:state"
	sigmaSetTimeout  = time.Minute
	maxSigmaSetBytes = 64 << 20
)

// publishSigmaSet puts the rule set version of dir into the cluster.
func publishSigmaSet(cl *cluster.Cluster, dir, version string) error {
	root := filepath.Join(dir, version)
	files := map[string]string{setVersionField: version}
	total := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if total += len(data); total > maxSigmaSetBytes {
			return fmt.Errorf("the rule set is larger than %d MB", maxSigmaSetBytes>>20)
		}
		rel, _ := filepath.Rel(root, path)
		files[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		return err
	}
	return cl.Set(sigmaSetName).Within(sigmaSetTimeout).Replace(files)
}

// sigmaFollower writes the set another worker published into this
// worker's sigma.sync.dir and points "current" at it.
type sigmaFollower struct {
	set *cluster.Set
	ver int64
}

func (f *sigmaFollower) sync(cfg *config.Config, log *slog.Logger) error {
	dir := cfg.Sigma.Sync.Dir
	if dir == "" {
		return nil
	}
	ver, err := f.set.Version()
	if err != nil || ver == f.ver || ver == 0 {
		return err
	}
	files, ver, err := f.set.Load()
	if err != nil {
		return err
	}
	version := files[setVersionField]
	if version == "" || !validSetName(version) || filepath.Base(cfg.SyncedSigma()) == version {
		f.ver = ver
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(dir, ".download-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for rel, data := range files {
		if rel == setVersionField {
			continue
		}
		path := filepath.Join(tmp, filepath.FromSlash(rel))
		if !filepath.IsLocal(filepath.FromSlash(rel)) {
			continue // not a path inside the set
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(data), 0o640); err != nil {
			return err
		}
	}
	prev := filepath.Base(cfg.SyncedSigma())
	if err := os.RemoveAll(filepath.Join(dir, version)); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, version)); err != nil {
		return err
	}
	if err := state.WriteFileAtomic(filepath.Join(dir, config.SyncedSigmaPointer), []byte(version+"\n"), 0o640); err != nil {
		return err
	}
	pruneSigmaSets(dir, version, prev, log)
	f.ver = ver
	log.Info("sigma rules taken from the cluster", "version", version, "files", len(files)-1)
	return nil
}

var setName = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z(-[0-9]+)?$`)

func validSetName(s string) bool { return setName.MatchString(s) }

// loopback reports whether host is this machine.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// dashboardAuth sets up the dashboard's OpenID Connect sign-in, or returns
// nil behind a login proxy. Sign-ins are signed with a key every worker
// shares (the cluster's, or dashboard.key next to state.bans_file), so one
// counts on all of them and survives a restart.
func dashboardAuth(cfg *config.Config, cl *cluster.Cluster, log *slog.Logger) (*api.DashboardAuth, error) {
	if cfg.Dashboard.Auth != "oidc" {
		return nil, nil
	}
	keyFile := ""
	if cfg.State.BansFile != "" {
		keyFile = filepath.Join(filepath.Dir(cfg.State.BansFile), "dashboard.key")
	}
	key, err := sharedToken(cl, "dashboard-key", "", keyFile, 0o600, true, log)
	if err != nil {
		return nil, fmt.Errorf("dashboard key: %w", err)
	}
	if key == "" {
		key = randomToken()
		log.Warn("dashboard sign-ins are signed with this process's own key: set state.bans_file to keep them across restarts and workers")
	}
	auth := api.NewDashboardAuth(cfg.Dashboard.OIDC, nil)
	auth.SetKey([]byte(key))
	if cl != nil {
		cl.Watch("dashboard-key", func(k string) { auth.SetKey([]byte(k)) })
	}
	return auth, nil
}
