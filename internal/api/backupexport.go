package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/0x3e4/tempeh/internal/backup"
	"github.com/0x3e4/tempeh/internal/state"
)

// Snapshots taken elsewhere (docs "Backup and restore"): an export is a
// snapshot as an archive, to keep off the host or take to another; with a
// passphrase it carries the secrets set on the dashboard and the API
// tokens, sealed. An import keeps such an archive as a snapshot of its own,
// which restores as any other; its secrets are opened with the passphrase,
// and only when the restore names them.

// sectionSecrets is the sealed secrets of an imported snapshot, as a
// section a restore may name.
const sectionSecrets = "secrets"

// sectionSealed is its state: what it holds shows only once opened.
const sectionSealed = "sealed"

// SealedSecrets is what an export seals: the secrets set on the dashboard
// and the API tokens made with a role (their hashes; a token is never
// kept).
type SealedSecrets struct {
	// HubNodes are the nodes of the rule hub, with the hashes of their
	// tokens, as of the API tokens.
	HubNodes []state.HubNode    `json:"hub_nodes,omitempty"`
	Secrets  map[string]string  `json:"secrets"`
	Tokens   []state.TokenEntry `json:"tokens"`
	Sealed   time.Time          `json:"sealed"`
	By       string             `json:"by,omitempty"`
}

// BackupExport is the body of POST /v1/backups/{id}/export: a passphrase
// seals the secrets as they are now into the export.
type BackupExport struct {
	Passphrase string `json:"passphrase"`
}

// exportBackup answers the snapshot as an archive: as it is kept (an
// imported one with the secrets it came with, still sealed), by GET or a
// POST without a passphrase; a POST with one seals the secrets now in it.
func (a *API) exportBackup(w http.ResponseWriter, r *http.Request) {
	snap, ok := a.openBackup(w, r)
	if !ok {
		return
	}
	note(r, "snapshot", snap.ID)
	var sealed []byte
	var req BackupExport
	if r.Method == http.MethodPost {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	// A POST without a passphrase is the archive as kept: what the
	// dashboard sends, as a browser's GET of its own page carries no
	// Origin, which its changes need.
	if req.Passphrase != "" {
		if err := backup.CheckPassphrase(req.Passphrase); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		plain, names := a.secretsNow(a.actor(r))
		// One at a time, as restores: each takes scrypt's 128 MiB.
		a.restoring.Lock()
		var err error
		sealed, err = backup.Seal(plain, req.Passphrase, snap.Digest, snap.ID)
		a.restoring.Unlock()
		if err != nil {
			failed(w, err)
			return
		}
		note(r, "secrets", names)
	}
	var buf bytes.Buffer
	if err := backup.Export(&buf, snap, sealed); err != nil {
		failed(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "tempeh-"+snap.ID+".tar.gz"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	w.Write(buf.Bytes())
}

// secretsNow is what an export seals, and the names of what it holds (for
// the audit log: never a value).
func (a *API) secretsNow(by string) ([]byte, []string) {
	s := SealedSecrets{Secrets: a.Secrets.Values(), Tokens: []state.TokenEntry{}, Sealed: time.Now().UTC(), By: by}
	if a.Tokens != nil {
		s.Tokens = a.Tokens.List()
	}
	if a.RuleHub != nil {
		s.HubNodes, _ = a.RuleHub.Nodes().List()
	}
	names := make([]string, 0, len(s.Secrets)+len(s.Tokens))
	for n := range s.Secrets {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, t := range s.Tokens {
		names = append(names, "token "+t.ID)
	}
	for _, n := range s.HubNodes {
		names = append(names, "node "+n.ID)
	}
	b, _ := json.Marshal(s)
	return b, names
}

// importBackup keeps the archive in the body as a snapshot.
func (a *API) importBackup(w http.ResponseWriter, r *http.Request) {
	s, ok := a.backups(w)
	if !ok {
		return
	}
	m, err := s.Import(http.MaxBytesReader(w, r.Body, backup.MaxImport), a.actor(r))
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "not taken: "+err.Error())
		return
	}
	note(r, "snapshot", m.ID, "from", m.From, "name", m.Name)
	writeJSON(w, http.StatusCreated, m)
}

// sealedSection is the secrets an imported snapshot came with, as a
// section: sealed, so what it holds shows only once opened. Where and
// when they were sealed shows as the archive says it; the passphrase
// checks it.
func sealedSection(snap *backup.Snapshot) (BackupSection, bool) {
	box, ok := snap.File(backup.SecretsPath)
	if !ok {
		return BackupSection{}, false
	}
	sec := BackupSection{Key: sectionSecrets, State: sectionSealed, Version: "sealed"}
	if info, err := backup.Info(box); err != nil {
		sec.Diff = "cannot be read: " + err.Error()
	} else {
		sec.Diff = fmt.Sprintf("sealed with snapshot %s at %s (as the archive says; opening them checks it)",
			info.Of, info.At.UTC().Format(time.RFC3339))
	}
	return sec, true
}

// tokenID is a token's id as NewToken makes them.
var tokenID = regexp.MustCompile(`^[0-9a-f]{8}$`)

// openSecrets opens the snapshot's sealed secrets with the passphrase and
// checks each: a name a secret may have, a token as tempeh makes them (an
// id, a name as createToken takes one, a role).
func openSecrets(snap *backup.Snapshot, passphrase string) (SealedSecrets, error) {
	box, ok := snap.File(backup.SecretsPath)
	if !ok {
		return SealedSecrets{}, errors.New("the snapshot holds no secrets")
	}
	if passphrase == "" {
		return SealedSecrets{}, errors.New("the secrets are sealed: send the passphrase they were sealed with")
	}
	plain, _, err := backup.Unseal(box, passphrase, snap.Digest)
	if err != nil {
		return SealedSecrets{}, err
	}
	var s SealedSecrets
	if err := json.Unmarshal(plain, &s); err != nil {
		return SealedSecrets{}, fmt.Errorf("the secrets: %w", err)
	}
	for n, v := range s.Secrets {
		if !state.ValidSecret(n, v) {
			return SealedSecrets{}, fmt.Errorf("the secrets hold %q, which is no secret tempeh keeps", n)
		}
	}
	ids := map[string]bool{}
	for _, t := range s.Tokens {
		name := strings.TrimSpace(t.Name)
		if !state.ValidToken(t) || !tokenID.MatchString(t.ID) || ids[t.ID] ||
			name == "" || len(name) > 64 || strings.ContainsFunc(name, unicode.IsControl) {
			return SealedSecrets{}, fmt.Errorf("the secrets hold a token %q that is not one tempeh makes", t.ID)
		}
		ids[t.ID] = true
	}
	for _, n := range s.HubNodes {
		if !state.ValidHubNode(n) || ids["node "+n.ID] {
			return SealedSecrets{}, fmt.Errorf("the secrets hold a node %.20q of the rule hub that is not one tempeh makes", n.ID)
		}
		ids["node "+n.ID] = true
	}
	return s, nil
}

// secretsFit says why the secrets and tokens opened could not all be set
// here now: no place for them, the tables not shared yet (Redis), or no
// room. Checked before a restore writes anything.
func (a *API) secretsFit(s SealedSecrets) (int, error) {
	names := slices.Collect(maps.Keys(s.Secrets))
	ids := make([]string, 0, len(s.Tokens))
	for _, t := range s.Tokens {
		ids = append(ids, t.ID)
	}
	check := func(what string, n int, there bool, fits func() error) (int, error) {
		if n == 0 {
			return 0, nil
		}
		if !there {
			return http.StatusConflict, fmt.Errorf("no %s are kept here", what)
		}
		if err := fits(); errors.Is(err, state.ErrNotShared) {
			return http.StatusServiceUnavailable, fmt.Errorf("%s: %w", what, err)
		} else if err != nil {
			return http.StatusUnprocessableEntity, fmt.Errorf("%s: %w", what, err)
		}
		return 0, nil
	}
	if code, err := check("secrets", len(names), a.Secrets != nil, func() error { return a.Secrets.Fits(names) }); err != nil {
		return code, err
	}
	if code, err := check("API tokens", len(ids), a.Tokens != nil, func() error { return a.Tokens.Fits(ids) }); err != nil {
		return code, err
	}
	nodes := make([]string, 0, len(s.HubNodes))
	for _, n := range s.HubNodes {
		nodes = append(nodes, n.ID)
	}
	return check("nodes of the rule hub", len(nodes), a.RuleHub != nil, func() error { return a.RuleHub.Nodes().Fits(nodes) })
}

// putSecrets sets the secrets and tokens opened, over those of the same
// name or id; those not in them stay. Each table takes them all or none
// (secretsFit checked they fit). It says the names of what it set.
func (a *API) putSecrets(s SealedSecrets, by string) ([]string, error) {
	var set []string
	if len(s.Secrets) > 0 {
		if err := a.Secrets.SetMany(s.Secrets, by); err != nil {
			return nil, fmt.Errorf("secrets: %w", err)
		}
		set = slices.Sorted(maps.Keys(s.Secrets))
	}
	if len(s.Tokens) > 0 {
		if err := a.Tokens.AddMany(s.Tokens); err != nil {
			return set, fmt.Errorf("API tokens: %w", err)
		}
		for _, t := range s.Tokens {
			set = append(set, "token "+t.ID)
		}
	}
	if len(s.HubNodes) > 0 {
		if err := a.RuleHub.Nodes().AddMany(s.HubNodes); err != nil {
			return set, fmt.Errorf("nodes of the rule hub: %w", err)
		}
		for _, n := range s.HubNodes {
			set = append(set, "node "+n.ID)
		}
	}
	return set, nil
}
