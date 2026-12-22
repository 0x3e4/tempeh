package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/backup"
	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/sigma"
	"github.com/0x3e4/tempeh/internal/state"
)

// Snapshots of the configuration (docs "Backup and restore"): made by hand,
// once a day, and before every restore; looked at against what runs now,
// section by section; put back a section at a time.

// localSections are the settings of tempeh.yaml a restore never touches:
// those of this machine (its ports, certificates, paths, its link to the
// other workers), write_config, which decides whether the file is written
// at all, and upstream and upstream_allow, the addresses only tempeh.yaml
// may send to past the route guard. They show in a snapshot, and stay as
// they are.
var localSections = []string{"listen", "tls", "admin", "cluster", "state", "events", "audit", "logging", "write_config",
	"kernel", "geoip", "backup", "policies", "policies_dir", "upstream", "upstream_allow"}

// localPaths are settings of this machine inside sections a restore puts
// back: a section whose snapshot has another value at one of them is not
// restored (the port or path it names may be wrong here), and the setting
// is changed by hand first.
var localPaths = [][]string{
	{"dashboard", "listen"}, {"dashboard", "docs_dir"}, {"dashboard", "mcp", "listen"},
	{"feeds", "dir"}, {"integrations", "dir"}, {"challenge", "key_file"}, {"stats", "history_dir"},
	{"sigma", "paths"}, {"sigma", "custom_dir"}, {"sigma", "sync", "dir"},
	{"rule_sources", "dir"},
}

// The rules added on the dashboard or through the API are two sections of
// their own, named as their directories in a snapshot.
const (
	sectionPolicies = backup.PoliciesDir
	sectionSigma    = backup.SigmaDir
)

// What a restore of a section would do.
const (
	sectionSame    = "same"    // nothing
	sectionChanged = "changed" // put it back as it was
	sectionAdded   = "added"   // the snapshot has it, the file not: put it in
	sectionRemoved = "removed" // the file has it, the snapshot not: take it out
)

// BackupSection is one section of a snapshot, against what runs now.
type BackupSection struct {
	Key   string `json:"key"`
	State string `json:"state"`
	// Local: a setting of this machine, which a restore leaves alone.
	Local bool `json:"local,omitempty"`
	// Refused says why a restore of it is refused: a setting of this
	// machine in it that the snapshot has otherwise.
	Refused string `json:"refused,omitempty"`
	// Diff is what a restore would change, - what is there now, + what
	// the snapshot holds; a setting's secrets left out.
	Diff string `json:"diff,omitempty"`
	// Version is that of the section as it is now: a restore made on this
	// view sends it back (BackupRestore.Expect), and is refused when
	// someone changed the section since.
	Version string `json:"version"`
	// Files, for the rules' sections: each file a restore would change.
	Files []BackupFile `json:"files,omitempty"`
}

// BackupFile is a rule file a restore would put back, add or take out.
type BackupFile struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// BackupView is a snapshot with its sections against what runs now.
type BackupView struct {
	backup.Manifest
	Sections []BackupSection `json:"sections"`
	// Writes says whether tempeh.yaml can be written here; Why why not.
	Writes bool   `json:"writes"`
	Why    string `json:"why,omitempty"`
	// ConfigError says why tempeh.yaml's sections cannot be set against
	// the snapshot's (YAML tempeh does not edit: aliases, ? keys); the
	// rules' sections are there all the same.
	ConfigError string `json:"config_error,omitempty"`
	// At names the setup as this view saw it: tempeh.yaml whole and the
	// rule files. A restore that sends it back is refused when anything
	// changed since, a comment too (BackupRestore.At).
	At string `json:"at"`
}

// BackupCreate is the body of POST /v1/backups.
type BackupCreate struct {
	Name string `json:"name"`
}

// BackupRestore is the body of POST /v1/backups/{id}/restore: the sections
// to put back as the snapshot has them, and their versions as they were
// looked at (optional; BackupSection.Version).
type BackupRestore struct {
	Sections []string          `json:"sections"`
	Expect   map[string]string `json:"expect,omitempty"`
	// At, from the view the restore was chosen on (BackupView.At): refused
	// when the setup changed since in any way.
	At string `json:"at,omitempty"`
	// Passphrase opens the secrets an imported snapshot came with, when
	// Sections names them ("secrets").
	Passphrase string `json:"passphrase,omitempty"`
	// Confirm is the host the dashboard is opened under, typed: a restore
	// made there of what decides where that host goes (routingSections)
	// needs it.
	Confirm string `json:"confirm,omitempty"`
}

// routingSections decide where a host's requests go, and whether it is
// served: a restore of them from the dashboard may cut the dashboard off.
var routingSections = []string{"hosts", "routes", "backends", "upstream", "upstream_allow", "upstream_tls_verify", "upstream_post_quantum", "upstream_sni_from_host",
	"upstream_timeout", "upstream_balance", "upstream_health", "upstream_fail_timeout", "origin_lock", "trusted_proxies", "proxy_proof", "dashboard"}

// guardedHost is the host a restore from the dashboard must be confirmed
// for: the one the page is opened under, when the restore puts back what
// decides where it goes; "" for none (through the admin API, whoever runs
// it decides, as with the route editor's ctl).
func guardedHost(r *http.Request, ops []ConfigOp) string {
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		return ""
	}
	for _, o := range ops {
		if k := opKey(o); k != "" && slices.Contains(routingSections, k) {
			// The name the browser opened the page under (its Origin, which
			// dashboardAction checked), else the Host a proxy passed on.
			h := r.Host
			if u, err := url.Parse(r.Header.Get("Origin")); err == nil && u.Host != "" {
				h = u.Host
			}
			if hh, _, err := net.SplitHostPort(h); err == nil {
				h = hh
			}
			return strings.ToLower(strings.TrimSuffix(h, "."))
		}
	}
	return ""
}

// undoOps put the settings ops change back as the file has them now: what
// a restore that is not confirmed in time is undone with.
func (a *API) undoOps(ops []ConfigOp) ([]ConfigOp, error) {
	now, err := os.ReadFile(a.ConfigFile.Path)
	if err != nil {
		return nil, err
	}
	out := make([]ConfigOp, 0, len(ops))
	for _, o := range ops {
		k := opKey(o)
		text, ok, err := confedit.Section(now, k)
		if err != nil {
			return nil, err
		}
		if !ok {
			out = append(out, ConfigOp{Delete: []string{k}})
			continue
		}
		var v map[string]any
		if err := yaml.Unmarshal([]byte(text), &v); err != nil {
			return nil, err
		}
		out = append(out, ConfigOp{Set: []string{k}, Section: text, Value: jsonable(v[k])})
	}
	return out, nil
}

// BackupRestored says what a restore did.
type BackupRestored struct {
	// Before is the snapshot made of what was there before it.
	Before   string   `json:"before"`
	Restored []string `json:"restored"`
	Changed  bool     `json:"changed"`
	// Secrets is how many secrets and tokens were set from the sealed ones.
	Secrets int `json:"secrets,omitempty"`
	// Revert, with a restore from the dashboard of what decides where its
	// own host goes: the page confirms it through the new route
	// (POST /api/routing/confirm/{id}) by RevertAt, or tempeh.yaml's
	// sections go back as they were.
	Revert   string    `json:"revert,omitempty"`
	RevertAt time.Time `json:"revert_at,omitzero"`
}

func (a *API) backups(w http.ResponseWriter) (*backup.Store, bool) {
	if a.Backups == nil {
		writeErr(w, http.StatusConflict, "no snapshots are kept: set backup.dir, or state.bans_file, to a writable place")
		return nil, false
	}
	return a.Backups, true
}

// backupSources are where the files of a snapshot of the setup now are.
func (a *API) backupSources() backup.Sources {
	cfg := a.Config()
	src := backup.Sources{Policies: cfg.CustomPolicies(), Sigma: cfg.Sigma.CustomDir, Owned: ownedRule}
	if a.ConfigFile != nil {
		src.Config = a.ConfigFile.Path
	}
	return src
}

// ownedRule reports whether a rule file is one tempeh wrote, as storePolicy
// and addSigma write them: <id>.yml holding the one rule <id>. Another file
// in the directory was put there by hand, and snapshots and restores leave
// it alone.
func ownedRule(dir, name string, data []byte) bool {
	ids := ruleIDs(dir, data)
	return len(ids) == 1 && ids[0] == strings.TrimSuffix(name, ".yml")
}

// ruleIDs are the ids of the rules a file holds, read without compiling
// them; nil when it does not read.
func ruleIDs(dir string, data []byte) []string {
	if dir == sectionPolicies {
		var f policy.File
		if yaml.Unmarshal(data, &f) != nil {
			return nil
		}
		ids := make([]string, 0, len(f.Rules))
		for _, s := range f.Rules {
			ids = append(ids, s.ID)
		}
		return ids
	}
	var s struct {
		ID string `yaml:"id"`
	}
	if yaml.Unmarshal(data, &s) != nil || s.ID == "" {
		return nil
	}
	return []string{s.ID}
}

// Snapshot keeps the setup as it is now as a snapshot of kind (backup.Kind*).
func (a *API) Snapshot(kind, name, by string) (backup.Manifest, error) {
	if a.Backups == nil {
		return backup.Manifest{}, errors.New("no snapshots are kept")
	}
	files, err := backup.Collect(a.backupSources())
	if err != nil {
		return backup.Manifest{}, err
	}
	return a.Backups.Create(kind, name, by, files)
}

// DailySnapshot makes the day's snapshot when the setup changed since the
// newest one (backup.daily); made is false when there was none to make.
func (a *API) DailySnapshot() (backup.Manifest, bool, error) {
	if a.Backups == nil {
		return backup.Manifest{}, false, nil
	}
	files, err := backup.Collect(a.backupSources())
	if err != nil {
		return backup.Manifest{}, false, err
	}
	return a.Backups.Daily(files)
}

func (a *API) listBackups(w http.ResponseWriter, _ *http.Request) {
	s, ok := a.backups(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.List())
}

func (a *API) createBackup(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.backups(w); !ok {
		return
	}
	var req BackupCreate
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	m, err := a.Snapshot(backup.KindManual, req.Name, a.actor(r))
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "no snapshot made: "+redactSecrets(err.Error()))
		return
	}
	note(r, "snapshot", m.ID, "name", m.Name)
	writeJSON(w, http.StatusCreated, m)
}

func (a *API) removeBackup(w http.ResponseWriter, r *http.Request) {
	s, ok := a.backups(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	note(r, "snapshot", id)
	switch err := s.Delete(id); {
	case errors.Is(err, backup.ErrNotFound):
		writeErr(w, http.StatusNotFound, "no snapshot "+id)
	case err != nil:
		failed(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// openBackup reads the snapshot the request names, and answers when it
// cannot.
func (a *API) openBackup(w http.ResponseWriter, r *http.Request) (*backup.Snapshot, bool) {
	s, ok := a.backups(w)
	if !ok {
		return nil, false
	}
	snap, err := s.Open(r.PathValue("id"))
	switch {
	case errors.Is(err, backup.ErrNotFound):
		writeErr(w, http.StatusNotFound, "no snapshot "+r.PathValue("id"))
		return nil, false
	case err != nil:
		writeErr(w, http.StatusUnprocessableEntity, "the snapshot cannot be read: "+err.Error())
		return nil, false
	}
	return snap, true
}

func (a *API) getBackup(w http.ResponseWriter, r *http.Request) {
	snap, ok := a.openBackup(w, r)
	if !ok {
		return
	}
	view, err := a.backupView(snap)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, redactSecrets(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// backupView sets the snapshot's sections against what runs now.
func (a *API) backupView(snap *backup.Snapshot) (BackupView, error) {
	view := BackupView{Manifest: snap.Manifest, Sections: []BackupSection{}}
	st := a.configFileState()
	view.Writes, view.Why = st.Writes, st.Why
	at := sha256.New()
	then, hasConfig := snap.File(backup.ConfigPath)
	if a.ConfigFile != nil {
		now, err := os.ReadFile(a.ConfigFile.Path)
		if err != nil {
			return view, err
		}
		at.Write(now)
		if hasConfig {
			secs, err := configSections(now, then)
			if err != nil {
				view.ConfigError = redactSecrets(err.Error())
			}
			view.Sections = append(view.Sections, secs...)
		}
	}
	src := a.backupSources()
	for _, d := range []struct{ key, dir string }{{sectionPolicies, src.Policies}, {sectionSigma, src.Sigma}} {
		if d.dir == "" {
			continue
		}
		key := d.key
		now, err := backup.ReadRules(d.dir, func(name string, data []byte) bool { return ownedRule(key, name, data) })
		if err != nil {
			return view, err
		}
		fmt.Fprintf(at, "\x00%s\x00%s", key, backup.Digest(now))
		view.Sections = append(view.Sections, ruleSection(d.key, now, snap.Under(d.key)))
	}
	if sec, ok := sealedSection(snap); ok {
		view.Sections = append(view.Sections, sec)
	}
	view.At = hex.EncodeToString(at.Sum(nil))[:16]
	return view, nil
}

// configSections sets each top-level setting of the snapshot's tempeh.yaml
// (then) against the file now, in the file's order, those only the
// snapshot has after them.
func configSections(now, then []byte) ([]BackupSection, error) {
	nowDoc, err := confedit.Parse(now)
	if err != nil {
		return nil, fmt.Errorf("tempeh.yaml: %w", err)
	}
	nowKeys, err := confedit.TopKeys(now)
	if err != nil {
		return nil, err
	}
	thenKeys, err := confedit.TopKeys(then)
	if err != nil {
		return nil, fmt.Errorf("the snapshot's tempeh.yaml: %w", err)
	}
	keys := slices.Clone(nowKeys)
	for _, k := range thenKeys {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	nowData, err := decodeConfig(now)
	if err != nil {
		return nil, err
	}
	thenData, err := decodeConfig(then)
	if err != nil {
		return nil, err
	}
	out := make([]BackupSection, 0, len(keys))
	for _, k := range keys {
		a, inNow, err := confedit.Section(now, k)
		if err != nil {
			return nil, err
		}
		b, inThen, err := confedit.Section(then, k)
		if err != nil {
			return nil, err
		}
		sec := BackupSection{Key: k, Local: slices.Contains(localSections, k), Version: confedit.ValueVersion(nowDoc, []string{k})}
		// The diff is made of the two texts with their secrets left out,
		// each read from its start: a part of a diff that starts inside a
		// secret's value shows none of it.
		ma, mb := maskSecrets(a), maskSecrets(b)
		switch {
		case a == b:
			sec.State = sectionSame
		case !inNow:
			sec.State, sec.Diff = sectionAdded, whole(mb, "+")
		case !inThen:
			sec.State, sec.Diff = sectionRemoved, whole(ma, "-")
		case ma == mb:
			sec.State, sec.Diff = sectionChanged, "(only values left out here as secrets differ)"
		default:
			sec.State, sec.Diff = sectionChanged, confedit.Diff([]byte(ma), []byte(mb))
		}
		if sec.Local {
			sec.Refused = k + " is a setting of this machine, which a restore leaves alone: change it in tempeh.yaml"
		} else if sec.State != sectionSame {
			sec.Refused = restoreRefused(k, nowData, thenData, "the snapshot")
		}
		out = append(out, sec)
	}
	return out, nil
}

// valueAt is the value at path in m, nil when there is none.
func valueAt(m map[string]any, path []string) any {
	var cur any = m
	for _, k := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

// maskSecrets is a section of tempeh.yaml for an admin to look at before a
// restore: whole, as what is to change must show, but for where a secret
// may be. That is a URL's user, password and query (redactSecrets), and the
// value of a key that names a secret or is a header's (written with
// capitals), with all that is under it, a list at the key's own
// indentation too. A line or comment that names a secret goes as well. The
// audit log keeps the stricter redactDiff.
func maskSecrets(text string) string {
	lines := strings.Split(redactSecrets(text), "\n")
	under := -1 // the column of a key whose value is left out, while lines under it follow
	for i, l := range lines {
		trimmed := strings.TrimLeft(l, " ")
		indent := len(l) - len(trimmed)
		if under >= 0 {
			if trimmed == "" || indent > under || indent == under && strings.HasPrefix(trimmed, "-") {
				if trimmed != "" {
					lines[i] = l[:indent] + "…"
				}
				continue
			}
			under = -1
		}
		m := diffKey.FindStringSubmatch(l)
		switch {
		case m != nil:
			key := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(m[1]), "-"))
			key = strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(key, ":")), ":")
			if v := strings.TrimSpace(m[2]); machinePathKey(key) && strings.ToLower(key) == key && v != "" && !strings.ContainsAny(v[:1], "{[|>&*!") {
				// A file's or directory's path: no secret, and what a
				// restore would point tempeh at must show.
			} else if diffSecretKey.MatchString(key) || strings.ToLower(key) != key {
				lines[i] = m[1] + " …"
				under = len(m[1]) - len(strings.TrimLeft(strings.TrimPrefix(strings.TrimLeft(m[1], " "), "-"), " ")) // the key's column
			} else if diffSecretKey.MatchString(m[2]) {
				lines[i] = m[1] + " …" // a {flow} value with a secret's key in it
			}
		case diffSecretKey.MatchString(trimmed):
			lines[i] = l[:indent] + "…"
		}
	}
	return strings.Join(lines, "\n")
}

// whole is every line of text, each with sign before it: a section that
// comes or goes as a diff.
func whole(text, sign string) string {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for i, l := range lines {
		lines[i] = sign + l
	}
	return strings.Join(lines, "\n")
}

// ruleSection sets the rule files of a snapshot (then) against those in
// their directory now. The rules are not secret: the dashboard shows them
// whole, and so does the diff.
func ruleSection(key string, now, then map[string][]byte) BackupSection {
	sec := BackupSection{Key: key, State: sectionSame, Version: backup.Digest(now)}
	var diff []string
	names := slices.Sorted(maps.Keys(now))
	for n := range then {
		if _, ok := now[n]; !ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		a, inNow := now[n]
		b, inThen := then[n]
		f := BackupFile{Name: n}
		switch {
		case inNow && inThen && string(a) == string(b):
			continue
		case !inNow:
			f.State = sectionAdded
			diff = append(diff, "@@ "+n+" (added)", whole(string(b), "+"))
		case !inThen:
			f.State = sectionRemoved
			diff = append(diff, "@@ "+n+" (removed)", whole(string(a), "-"))
		default:
			f.State = sectionChanged
			diff = append(diff, "@@ "+n, confedit.Diff(a, b))
		}
		sec.Files = append(sec.Files, f)
	}
	if len(sec.Files) > 0 {
		sec.State = sectionChanged
		sec.Diff = strings.Join(diff, "\n")
		if lines := strings.Split(sec.Diff, "\n"); len(lines) > 400 {
			sec.Diff = strings.Join(lines[:400], "\n") + fmt.Sprintf("\n... %d lines more", len(lines)-400)
		}
	}
	return sec
}

// restoreBackup puts the sections asked for back as the snapshot has
// them. All is checked first (tempeh.yaml as tempeh would load it, each
// rule as it would compile), then what runs now is kept as a snapshot of
// its own, then the file is written, the rules put back, and tempeh
// reloads once.
func (a *API) restoreBackup(w http.ResponseWriter, r *http.Request) {
	snap, ok := a.openBackup(w, r)
	if !ok {
		return
	}
	var req BackupRestore
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	note(r, "snapshot", snap.ID, "sections", strings.Join(req.Sections, ","))
	if len(req.Sections) == 0 {
		writeErr(w, http.StatusBadRequest, "name the sections to restore")
		return
	}
	a.restoring.Lock()
	defer a.restoring.Unlock()
	view, err := a.backupView(snap)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, redactSecrets(err.Error()))
		return
	}
	if req.At != "" && req.At != view.At {
		writeErr(w, http.StatusConflict, "the setup changed since the snapshot was looked at: look again to see what changed")
		return
	}
	byKey := map[string]BackupSection{}
	for _, s := range view.Sections {
		byKey[s.Key] = s
	}
	var ops []ConfigOp
	var rules []BackupSection
	var restored []string
	var secrets *SealedSecrets
	for _, k := range req.Sections {
		s, ok := byKey[k]
		switch {
		case !ok && view.ConfigError != "" && k != sectionPolicies && k != sectionSigma:
			writeErr(w, http.StatusUnprocessableEntity, "tempeh.yaml's settings cannot be set against the snapshot's: "+view.ConfigError)
			return
		case !ok:
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("the snapshot and the setup now have no section %q", k))
			return
		case s.Refused != "":
			writeErr(w, http.StatusBadRequest, s.Refused)
			return
		case req.Expect[k] != "" && req.Expect[k] != s.Version:
			writeErr(w, http.StatusConflict, k+" changed since it was looked at: open the snapshot again to see what changed")
			return
		case slices.Contains(restored, k):
			continue
		case s.State == sectionSame:
			continue
		}
		restored = append(restored, k)
		if k == sectionPolicies || k == sectionSigma {
			rules = append(rules, s)
			continue
		}
		if k == sectionSecrets {
			opened, err := openSecrets(snap, req.Passphrase)
			if err != nil {
				writeErr(w, http.StatusUnprocessableEntity, err.Error())
				return
			}
			secrets = &opened
			continue
		}
		op, err := sectionOp(snap, k, s)
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		ops = append(ops, op)
	}
	if len(restored) == 0 {
		writeJSON(w, http.StatusOK, BackupRestored{Restored: []string{}})
		return
	}
	// Checked before anything is written.
	if len(ops) > 0 {
		if !view.Writes {
			writeErr(w, http.StatusConflict, "tempeh.yaml cannot be written here: "+view.Why)
			return
		}
		changes, err := a.changes(copyOps(ops))
		if err == nil {
			_, _, err = a.ConfigFile.Plan(changes...)
		}
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "the snapshot's settings would not load: "+redactSecrets(err.Error()))
			return
		}
	}
	for _, s := range rules {
		if err := a.checkRules(s, snap); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	if secrets != nil {
		if code, err := a.secretsFit(*secrets); err != nil {
			writeErr(w, code, "nothing restored: "+err.Error())
			return
		}
	}
	guard := guardedHost(r, ops)
	var undo []ConfigOp
	if guard != "" {
		if !strings.EqualFold(strings.TrimSpace(req.Confirm), guard) {
			writeJSON(w, http.StatusPreconditionRequired, map[string]any{"error": "the dashboard is opened under " + guard +
				", and this restore puts back what decides where it goes: type the host to confirm; the settings go back unless the page confirms them through the new route within a minute",
				"confirm": guard})
			return
		}
		if undo, err = a.undoOps(ops); err != nil {
			writeErr(w, http.StatusInternalServerError, "nothing restored: "+redactSecrets(err.Error()))
			return
		}
	}
	before, err := a.Snapshot(backup.KindBeforeRestore, "before restoring "+snap.ID, a.actor(r))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "nothing restored: what runs now could not be kept first: "+redactSecrets(err.Error()))
		return
	}
	note(r, "before_snapshot", before.ID)
	out := BackupRestored{Before: before.ID, Restored: restored}
	if len(ops) > 0 {
		res, code, err := a.writeOps(r, ops...)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		out.Changed = res.Changed
		if undo != nil && res.Changed {
			// Each on what this restore left (read under the file's lock):
			// never over a later edit.
			for i := range undo {
				if i < len(res.Versions) {
					undo[i].Expect = res.Versions[i]
				}
			}
			out.Revert, out.RevertAt = a.reverts.start(a, undo, "restore of "+snap.ID, a.actor(r))
			note(r, "revert", out.Revert)
		}
	}
	for _, s := range rules {
		changed, err := a.putRules(s, snap)
		out.Changed = out.Changed || changed
		if err != nil {
			a.Reload() // what was put back so far
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("restored in part (%s is kept): %v%s", before.ID, err, goesBack(out)))
			return
		}
	}
	if secrets != nil {
		// Last: they take effect at once, and no reload needs them.
		set, err := a.putSecrets(*secrets, a.actor(r))
		note(r, "secrets", set)
		if err != nil {
			if out.Changed {
				a.Reload()
			}
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("restored in part (%s is kept; secrets set: %d): %v%s", before.ID, len(set), err, goesBack(out)))
			return
		}
		out.Secrets = len(set)
	}
	if out.Changed {
		if _, err := a.Reload(); err != nil {
			writeErr(w, http.StatusInternalServerError, "restored, but the reload failed: "+redactSecrets(err.Error())+goesBack(out))
			return
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// sectionOp is the change that puts setting k back as the snapshot has it,
// or takes it out when the snapshot has none, on the version looked at.
func sectionOp(snap *backup.Snapshot, k string, s BackupSection) (ConfigOp, error) {
	if s.State == sectionRemoved {
		return ConfigOp{Delete: []string{k}, Expect: s.Version}, nil
	}
	then, _ := snap.File(backup.ConfigPath)
	text, ok, err := confedit.Section(then, k)
	if err != nil || !ok {
		return ConfigOp{}, fmt.Errorf("the snapshot's %s cannot be read: %v", k, err)
	}
	var v any
	if err := yaml.Unmarshal([]byte(text), &v); err != nil {
		return ConfigOp{}, err
	}
	m, _ := v.(map[string]any)
	return ConfigOp{Set: []string{k}, Section: text, Value: jsonable(m[k]), Expect: s.Version}, nil
}

// jsonable is v with every mapping keyed by text, as JSON can carry it to a
// worker of an older version (ConfigOp.Section).
func jsonable(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = jsonable(x)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[fmt.Sprint(k)] = jsonable(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = jsonable(x)
		}
		return out
	}
	return v
}

// ruleDir is the directory of a rules' section, and the store that passes
// its files on to the other workers.
func (a *API) ruleDir(key string) (string, state.Store) {
	cfg := a.Config()
	if key == sectionPolicies {
		return cfg.CustomPolicies(), a.PolicyStore
	}
	return cfg.Sigma.CustomDir, a.SigmaStore
}

// checkRules checks each rule file a restore of the section would write
// (those added or changed; one the snapshot has as it is now is left as
// it is): it compiles, holds the one rule its name says, takes no id a
// rule file elsewhere has, and is no file put there by hand.
func (a *API) checkRules(s BackupSection, snap *backup.Snapshot) error {
	key := s.Key
	dir, _ := a.ruleDir(key)
	if dir == "" {
		return fmt.Errorf("%s cannot be restored: no directory for them is set", key)
	}
	cfg := a.Config()
	then := snap.Under(key)
	for _, f := range s.Files {
		if f.State == sectionRemoved {
			continue
		}
		name, data := f.Name, then[f.Name]
		id := strings.TrimSuffix(name, ".yml")
		if key == sectionPolicies {
			if err := loadError(data); err != nil {
				return fmt.Errorf("%s%s would not load: %v", key, name, err)
			}
		} else if _, err := sigma.Compile(data, cfg.Sigma.Options); err != nil {
			return fmt.Errorf("%s%s would not load: %v", key, name, err)
		}
		if !ownedRule(key, name, data) {
			return fmt.Errorf("%s%s holds %s, not the one rule %s its name says", key, name, strings.Join(ruleIDs(key, data), ", "), id)
		}
		if f.State == sectionAdded {
			// Not among tempeh's files now, but there: put there by hand.
			if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s%s: a file of that name, not one tempeh wrote, is there; move it away first", key, name)
			}
		}
		if st, exists := a.findRule(id); exists && filepath.Clean(st.File) != filepath.Clean(filepath.Join(dir, name)) {
			return fmt.Errorf("%s%s: rule id %s is used by %s", key, name, id, st.File)
		}
	}
	return nil
}

// putRules makes the section's directory hold the rule files the snapshot
// has: each changed or missing one written, each not in it taken out (only
// files tempeh wrote: one put there by hand stays), passed on to the other
// workers. A rule put back that was not there comes in shadow, as a rule
// added does: whatever it did then, it is looked at before it acts. One
// taken out loses its mode and its hits.
func (a *API) putRules(s BackupSection, snap *backup.Snapshot) (changed bool, err error) {
	dir, store := a.ruleDir(s.Key)
	then := snap.Under(s.Key)
	for _, f := range s.Files {
		id := strings.TrimSuffix(f.Name, ".yml")
		path := filepath.Join(dir, f.Name)
		if f.State == sectionRemoved {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return changed, err
			}
			changed = true
			if store != nil {
				if err := store.Delete(id); err != nil {
					return changed, fmt.Errorf("%s removed here, not on the other workers: %w", f.Name, err)
				}
			}
			_ = a.Modes.Set(id, "")
			_ = a.RuleHits.Forget(id) // a rule added later under its id starts from zero
			continue
		}
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return changed, err
		}
		if err := state.WriteFileAtomic(path, then[f.Name], 0o640); err != nil {
			return changed, err
		}
		changed = true
		if store != nil {
			if err := store.Put(id, string(then[f.Name])); err != nil {
				return changed, fmt.Errorf("%s put back here, not passed on to the other workers: %w", f.Name, err)
			}
		}
		if f.State == sectionAdded {
			if err := a.setAddedMode(id, modeKeep, false); err != nil {
				return changed, fmt.Errorf("%s put back, not in shadow: %w", f.Name, err)
			}
		}
	}
	return changed, nil
}

// opKey is the top-level setting a restore's op sets or takes out.
func opKey(o ConfigOp) string {
	switch {
	case len(o.Set) == 1:
		return o.Set[0]
	case len(o.Delete) == 1:
		return o.Delete[0]
	}
	return ""
}

// goesBack tells, after a restore that failed in part, that what it put
// into tempeh.yaml goes back as well: the page gets no revert to confirm.
func goesBack(out BackupRestored) string {
	if out.Revert == "" {
		return ""
	}
	return "; the restored settings of tempeh.yaml go back within a minute, as the page cannot confirm them now"
}
