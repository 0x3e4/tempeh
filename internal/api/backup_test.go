package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/agentsearch"
	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/backup"
	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/state"
)

func withBackups(t *testing.T) (*env, string) {
	t.Helper()
	e := setupWith(t, "policies_dir: "+filepath.Join(t.TempDir(), "policies")+"\n")
	path := withConfigFile(t, e)
	withAudit(t, e)
	e.a.Backups = &backup.Store{Dir: filepath.Join(e.dir, "backups"), Version: "1.2.3"}
	return e, path
}

func (e *env) json(method, path string, body any, out any) int {
	e.t.Helper()
	b, _ := json.Marshal(body)
	if body == nil {
		b = nil
	}
	return e.call(method, path, "admin", b, out)
}

func section(v BackupView, key string) BackupSection {
	for _, s := range v.Sections {
		if s.Key == key {
			return s
		}
	}
	return BackupSection{}
}

// A snapshot taken, the setup changed, and sections put back as they were:
// the file's comments with them, the rules' files, each checked first, and
// what was there before kept as a snapshot of its own.
func TestBackupRestore(t *testing.T) {
	e, path := withBackups(t)
	// By hand: a host with a comment above it.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("# the shop, and only the shop\nhosts: [shop.example.com]\nthresholds: {block: 70}\n")
	f.Close()
	e.a.Reload()
	if code := e.call("POST", "/v1/policies", "admin", []byte(countryRule), nil); code != 201 {
		t.Fatalf("policy: %d", code)
	}
	if code := e.call("POST", "/v1/sigma", "admin", []byte(customRule), nil); code != 201 {
		t.Fatalf("sigma: %d", code)
	}
	var m backup.Manifest
	if code := e.json("POST", "/v1/backups", BackupCreate{Name: "before the change"}, &m); code != 201 {
		t.Fatalf("snapshot: %d", code)
	}
	if m.Kind != backup.KindManual || m.Name != "before the change" || len(m.Files) != 3 {
		t.Fatalf("%+v", m)
	}

	// The change: other hosts, no thresholds, the policy changed, another
	// added, the Sigma rule gone.
	e.call("POST", "/v1/hosts", "admin", []byte(`{"names":["blog.example.com"]}`), nil)
	e.call("DELETE", "/v1/hosts/shop.example.com", "admin", nil, nil)
	b, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(b), "thresholds: {block: 70}\n", "", 1)), 0o640)
	e.a.Reload()
	if code := e.call("POST", "/v1/policies", "admin", []byte(strings.ReplaceAll(countryRule, "block", "tarpit")), nil); code != 201 {
		t.Fatal("policy changed", code)
	}
	if code := e.call("POST", "/v1/policies", "admin", []byte(strings.ReplaceAll(countryRule, "geo-only-shop", "geo-two")), nil); code != 201 {
		t.Fatal("policy added", code)
	}
	if code := e.call("DELETE", "/v1/sigma/7e1f3b2a-0c4d-4e5f-8a9b-1c2d3e4f5a6b", "admin", nil, nil); code != 204 {
		t.Fatal("sigma removed", code)
	}

	var v BackupView
	if code := e.json("GET", "/v1/backups/"+m.ID, nil, &v); code != 200 {
		t.Fatalf("show: %d", code)
	}
	hosts := section(v, "hosts")
	if hosts.State != sectionChanged || !strings.Contains(hosts.Diff, "+hosts: [shop.example.com]") {
		t.Fatalf("hosts: %+v", hosts)
	}
	if s := section(v, "thresholds"); s.State != sectionAdded {
		t.Fatalf("thresholds: %+v", s)
	}
	if s := section(v, "events"); !s.Local || s.State != sectionSame {
		t.Fatalf("events: %+v", s)
	}
	pol := section(v, sectionPolicies)
	if pol.State != sectionChanged || len(pol.Files) != 2 ||
		pol.Files[0] != (BackupFile{Name: "geo-only-shop.yml", State: sectionChanged}) ||
		pol.Files[1] != (BackupFile{Name: "geo-two.yml", State: sectionRemoved}) {
		t.Fatalf("policies: %+v", pol)
	}
	if s := section(v, sectionSigma); len(s.Files) != 1 || s.Files[0].State != sectionAdded {
		t.Fatalf("sigma: %+v", s)
	}

	// Refused, and nothing changed: a setting of this machine, a section
	// neither has, one changed since it was looked at.
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{"events"}}, nil); code != 400 {
		t.Fatalf("a local setting: %d", code)
	}
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{"nope"}}, nil); code != 400 {
		t.Fatalf("no such section: %d", code)
	}
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{"hosts"}, Expect: map[string]string{"hosts": "0123"}}, nil); code != 409 {
		t.Fatalf("changed since: %d", code)
	}
	fileHas(t, path, "blog.example.com")

	var out BackupRestored
	req := BackupRestore{Sections: []string{"hosts", "thresholds", sectionPolicies, sectionSigma},
		Expect: map[string]string{"hosts": hosts.Version, sectionPolicies: pol.Version}}
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", req, &out); code != 200 {
		t.Fatalf("restore: %d", code)
	}
	if !out.Changed || len(out.Restored) != 4 || !strings.HasSuffix(out.Before, "-before-restore") {
		t.Fatalf("%+v", out)
	}
	fileHas(t, path, "# the shop, and only the shop\nhosts: [shop.example.com]\n")
	fileHas(t, path, "thresholds: {block: 70}\n")
	fileLacks(t, path, "blog.example.com")
	if !e.a.Edge.Serves("shop.example.com") || e.a.Config().Thresholds.Block != 70 {
		t.Error("the restored settings are not in effect")
	}
	dir := e.a.Config().CustomPolicies()
	if b, _ := os.ReadFile(filepath.Join(dir, "geo-only-shop.yml")); !strings.Contains(string(b), "action: block") {
		t.Errorf("the policy is not as it was: %s", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "geo-two.yml")); !os.IsNotExist(err) {
		t.Error("the policy added since stays")
	}
	if st, ok := e.a.findRule("geo-two"); ok {
		t.Errorf("geo-two still loaded: %+v", st)
	}
	if st, ok := e.a.findRule("7e1f3b2a-0c4d-4e5f-8a9b-1c2d3e4f5a6b"); !ok || st.Mode == engine.ModeOff {
		t.Errorf("the Sigma rule is not back: %+v %v", st, ok)
	}

	// What was there before is a snapshot, which brings it back.
	before, err := e.a.Backups.Open(out.Before)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := before.File(backup.ConfigPath); !strings.Contains(string(b), "blog.example.com") {
		t.Fatalf("the snapshot before: %s", b)
	}
	if _, ok := before.Under(backup.PoliciesDir)["geo-two.yml"]; !ok {
		t.Fatal("the snapshot before lacks the policy added since")
	}

	// Again: nothing left to do.
	out = BackupRestored{}
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{"hosts", sectionPolicies}}, &out); code != 200 || out.Changed || len(out.Restored) != 0 {
		t.Fatalf("again: %d %+v", code, out)
	}

	// The audit log says which snapshot, which sections, and where what
	// was there before went.
	var page audit.Page
	e.call("GET", "/v1/audit?n=200", "admin", nil, &page)
	found := false
	for _, r := range page.Entries {
		if r.Fields["snapshot"] == m.ID && r.Fields["before_snapshot"] != nil && r.Fields["config_diff"] != nil {
			found = true
		}
	}
	if !found {
		t.Errorf("no audit record of the restore: %+v", page.Entries)
	}
	var l []backup.Listed
	e.json("GET", "/v1/backups", nil, &l)
	if len(l) != 2 {
		t.Fatalf("list: %+v", l)
	}
	if code := e.call("DELETE", "/v1/backups/"+m.ID, "admin", nil, nil); code != 204 {
		t.Fatalf("rm: %d", code)
	}
	if code := e.call("GET", "/v1/backups/"+m.ID, "admin", nil, nil); code != 404 {
		t.Fatalf("removed: %d", code)
	}
	// Readers see no snapshot: they hold the whole configuration.
	if code := e.call("GET", "/v1/backups", "reader", nil, nil); code != 403 {
		t.Fatalf("reader: %d", code)
	}
}

// A snapshot whose rules would not load, or that would not load as
// tempeh.yaml, is refused before anything is written.
func TestBackupRestoreChecksFirst(t *testing.T) {
	e, path := withBackups(t)
	now, _ := os.ReadFile(path)
	bad := map[string][]byte{
		backup.ConfigPath:                   append(append([]byte{}, now...), "hosts: [restored.example.com]\n"...),
		backup.PoliciesDir + "wrong-id.yml": []byte("rules:\n  - id: other\n    when: 'true'\n    action: block\n"),
	}
	m, err := e.a.Backups.Create(backup.KindManual, "", "", bad)
	if err != nil {
		t.Fatal(err)
	}
	req := BackupRestore{Sections: []string{"hosts", sectionPolicies}}
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", req, nil); code != 422 {
		t.Fatalf("a rule under another id: %d", code)
	}
	fileLacks(t, path, "restored.example.com")
	if l := e.a.Backups.List(); len(l) != 1 {
		t.Fatalf("a snapshot before a restore that did not happen: %+v", l)
	}

	unloadable := map[string][]byte{backup.ConfigPath: append(append([]byte{}, now...), "thresholds: {block: many}\n"...)}
	m, _ = e.a.Backups.Create(backup.KindManual, "", "", unloadable)
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{"thresholds"}}, nil); code != 422 {
		t.Fatalf("settings that would not load: %d", code)
	}
	fileLacks(t, path, "thresholds")
}

// A setting the snapshot lacks is taken out; the comment above it goes too.
func TestBackupRestoreRemoves(t *testing.T) {
	e, path := withBackups(t)
	m, err := e.a.Snapshot(backup.KindManual, "", "")
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("# stricter for a while\nthresholds: {block: 40}\n")
	f.Close()
	e.a.Reload()
	var v BackupView
	e.json("GET", "/v1/backups/"+m.ID, nil, &v)
	if s := section(v, "thresholds"); s.State != sectionRemoved || !strings.Contains(s.Diff, "-thresholds: {block: 40}") {
		t.Fatalf("%+v", s)
	}
	var out BackupRestored
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{"thresholds"}}, &out); code != 200 || !out.Changed {
		t.Fatalf("%d %+v", code, out)
	}
	fileLacks(t, path, "thresholds")
	fileLacks(t, path, "stricter")
	if e.a.Config().Thresholds.Block == 40 {
		t.Error("the setting taken out is still in effect")
	}
	if !slices.ContainsFunc(e.a.Backups.List(), func(l backup.Listed) bool { return l.Kind == backup.KindBeforeRestore }) {
		t.Error("no snapshot before")
	}
}

// Without a place for snapshots, the API says so.
func TestBackupNone(t *testing.T) {
	e := setup(t)
	if code := e.call("GET", "/v1/backups", "admin", nil, nil); code != 409 {
		t.Fatalf("%d", code)
	}
}

// The preview shows what is to change, and no secret written inline.
func TestMaskSecrets(t *testing.T) {
	in := strings.Join([]string{
		"dashboard:",
		"  oidc:",
		"    client_secret: s3cr3t-value",
		"    issuer: https://id.example.com/realms/x?token=abc",
		"  headers:",
		"    Authorization: Bearer abc.def",
		"  private_key: |",
		"    -----BEGIN KEY-----",
		"    MIIEsecret",
		"  roles: {admin: [ops]}",
		"  extra: {api_key: zzz}",
		"  tokens:",
		"  - listsecret1",
		"  - listsecret2",
		"  hosts: [shop.example.com]",
		"  items:",
		"    - name: a",
		"      password: itempw",
		"      host: a.example.com",
		"  - https://user:pw@hooks.example.com/x?sig=1",
		"  # old password was hunter2",
		"tls:",
		"  key_file: |",
		"    PEMINLINE",
		"  client_secret_file: /run/secrets/oidc",
		"upstream: http://10.0.0.5:8080",
	}, "\n")
	out := maskSecrets(in)
	for _, secret := range []string{"s3cr3t", "token=abc", "Bearer", "MIIEsecret", "BEGIN KEY", "zzz", "listsecret", "itempw", "pw@", "sig=1", "hunter2", "PEMINLINE"} {
		if strings.Contains(out, secret) {
			t.Errorf("%q shows:\n%s", secret, out)
		}
	}
	for _, shown := range []string{"  hosts: [shop.example.com]", "    issuer: https://id.example.com/realms/x?…",
		"  roles: {admin: [ops]}", "upstream: http://10.0.0.5:8080", "    client_secret: …", "    Authorization: …",
		"      host: a.example.com", "    - name: a", "  client_secret_file: /run/secrets/oidc"} {
		if !strings.Contains(out, shown) {
			t.Errorf("%q does not show:\n%s", shown, out)
		}
	}
	// A secret changed far from its key still shows no part of it: the
	// diff is made of the masked texts.
	long := "notify:\n  key: |\n" + strings.Repeat("    line\n", 10) + "    SECRETLINE\n"
	if d := confedit.Diff([]byte(maskSecrets(long)), []byte(maskSecrets(strings.Replace(long, "SECRETLINE", "OTHERLINE", 1)))); strings.Contains(d, "LINE") {
		t.Errorf("a part inside a secret shows:\n%s", d)
	}
}

// A rule put back that was gone comes in shadow, whatever it did when the
// snapshot was made; one taken out loses its mode.
func TestBackupRestoredRuleInShadow(t *testing.T) {
	e, _ := withBackups(t)
	if code := e.call("POST", "/v1/policies?mode=enforce", "admin", []byte(countryRule), nil); code != 201 {
		t.Fatalf("policy: %d", code)
	}
	m, err := e.a.Snapshot(backup.KindManual, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if code := e.call("DELETE", "/v1/policies/geo-only-shop", "admin", nil, nil); code != 204 {
		t.Fatal(code)
	}
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{sectionPolicies}}, nil); code != 200 {
		t.Fatal(code)
	}
	if st, ok := e.a.findRule("geo-only-shop"); !ok || st.Mode != engine.ModeShadow {
		t.Fatalf("put back as %+v %v, not in shadow", st, ok)
	}
	// And taken out again by restoring a snapshot without it.
	empty, _ := e.a.Backups.Create(backup.KindManual, "", "", map[string][]byte{})
	if code := e.json("POST", "/v1/backups/"+empty.ID+"/restore", BackupRestore{Sections: []string{sectionPolicies}}, nil); code != 200 {
		t.Fatal(code)
	}
	if mode, ok := e.a.Modes.All()["geo-only-shop"]; ok {
		t.Fatalf("the rule taken out keeps its mode %s", mode)
	}
}

// Files put in the rules' directories by hand are no part of a snapshot,
// do not stop a restore, and stay.
func TestBackupLeavesHandFiles(t *testing.T) {
	e, _ := withBackups(t)
	dir := e.a.Config().CustomPolicies()
	os.MkdirAll(dir, 0o750)
	hand := filepath.Join(dir, "by-hand.yml") // a name as tempeh writes them, another rule in it
	os.WriteFile(hand, []byte("rules:\n  - id: someone-elses\n    when: 'false'\n    action: block\n"), 0o640)
	if code := e.call("POST", "/v1/policies", "admin", []byte(countryRule), nil); code != 201 {
		t.Fatal(code)
	}
	m, err := e.a.Snapshot(backup.KindManual, "", "")
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := e.a.Backups.Open(m.ID)
	if _, ok := snap.Under(backup.PoliciesDir)["by-hand.yml"]; ok {
		t.Fatal("the hand-made file is in the snapshot")
	}
	e.call("DELETE", "/v1/policies/geo-only-shop", "admin", nil, nil)
	var out BackupRestored
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{sectionPolicies}}, &out); code != 200 || !out.Changed {
		t.Fatalf("%d %+v", code, out)
	}
	if _, err := os.Stat(hand); err != nil {
		t.Fatal("the hand-made file went:", err)
	}
	// A snapshot's rule whose name a hand-made file has is not written
	// over it.
	os.Remove(filepath.Join(dir, "geo-only-shop.yml"))
	os.WriteFile(filepath.Join(dir, "geo-only-shop.yml"), []byte("rules:\n  - id: mine\n    when: 'false'\n    action: block\n"), 0o640)
	e.a.Reload()
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{sectionPolicies}}, nil); code != 422 {
		t.Fatalf("over a hand-made file: %d", code)
	}
}

// A tempeh.yaml tempeh does not edit (aliases) still lets the rules be
// looked at and put back; the setup changed since show refuses a restore
// sent with show's At; a section whose machine settings differ is refused.
func TestBackupGuards(t *testing.T) {
	e, path := withBackups(t)
	if code := e.call("POST", "/v1/policies", "admin", []byte(countryRule), nil); code != 201 {
		t.Fatal(code)
	}
	b, _ := os.ReadFile(path)
	os.WriteFile(path, append(b, "dashboard: {listen: \":9100\", roles: {admin: [ops]}}\n"...), 0o640)
	m, err := e.a.Snapshot(backup.KindManual, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var v BackupView
	e.json("GET", "/v1/backups/"+m.ID, nil, &v)
	if v.At == "" {
		t.Fatal("no At")
	}
	// A comment added: the At of show no longer holds.
	os.WriteFile(path, append(append(b, "dashboard: {listen: \":9100\", roles: {admin: [ops]}}\n"...), "# a note\n"...), 0o640)
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{sectionPolicies}, At: v.At}, nil); code != 409 {
		t.Fatalf("At after a change: %d", code)
	}
	// The dashboard's port moved: its section is not put back.
	os.WriteFile(path, append(b, "dashboard: {listen: \":9200\", roles: {admin: [ops, sec]}}\n"...), 0o640)
	e.json("GET", "/v1/backups/"+m.ID, nil, &v)
	if s := section(v, "dashboard"); !strings.Contains(s.Refused, "dashboard.listen") {
		t.Fatalf("%+v", s)
	}
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{"dashboard"}}, nil); code != 400 {
		t.Fatalf("a section with another port: %d", code)
	}
	fileHas(t, path, ":9200")
	// Aliases in the file: its settings cannot be set against the
	// snapshot's, the rules can.
	os.WriteFile(path, append(b, "hosts: &h [a.example.com]\ndashboard: {hosts: *h}\n"...), 0o640)
	e.call("DELETE", "/v1/policies/geo-only-shop", "admin", nil, nil)
	v = BackupView{}
	if code := e.json("GET", "/v1/backups/"+m.ID, nil, &v); code != 200 || v.ConfigError == "" || section(v, sectionPolicies).State != sectionChanged {
		t.Fatalf("%d %+v", code, v)
	}
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{"hosts"}}, nil); code != 422 {
		t.Fatalf("a setting of a file with aliases: %d", code)
	}
	if code := e.json("POST", "/v1/backups/"+m.ID+"/restore", BackupRestore{Sections: []string{sectionPolicies}}, nil); code != 200 {
		t.Fatalf("the rules of a file with aliases: %d", code)
	}
}

// An export with the secrets sealed, taken into another tempeh: the
// setup restores as any snapshot, the secrets only with the passphrase
// and only when named.
func TestBackupExportImport(t *testing.T) {
	src, _ := withBackups(t)
	src.a.Secrets, _ = state.NewSecrets("", nil)
	src.a.Tokens, _ = state.NewTokens("")
	src.a.Secrets.Set(state.SecretAppriseKey, "apprise-s3cret", "ops")
	tok, id, hash := state.NewToken()
	src.a.Tokens.Add(state.TokenEntry{ID: id, Name: "grafana", Role: "viewer", Hash: hash})
	if code := src.call("POST", "/v1/policies", "admin", []byte(countryRule), nil); code != 201 {
		t.Fatal(code)
	}
	m, err := src.a.Snapshot(backup.KindManual, "before the move", "ops")
	if err != nil {
		t.Fatal(err)
	}
	// Without a passphrase: the setup, no secret.
	plain := rawCall(t, src, "GET", "/v1/backups/"+m.ID+"/export", nil, 200)
	if bytes.Contains(plain, []byte("apprise-s3cret")) {
		t.Fatal("a secret in an export without a passphrase")
	}
	if rawCall(t, src, "POST", "/v1/backups/"+m.ID+"/export", []byte(`{"passphrase":"short"}`), 400) == nil {
		t.Fatal("a short passphrase")
	}
	sealed := rawCall(t, src, "POST", "/v1/backups/"+m.ID+"/export", []byte(`{"passphrase":"correct horse battery"}`), 200)

	dst, path := withBackups(t)
	dst.a.Secrets, _ = state.NewSecrets("", nil)
	dst.a.Tokens, _ = state.NewTokens("")
	dst.a.Secrets.Set(state.SecretGreyNoise, "keep-me", "ops") // not in the export: stays
	var im backup.Manifest
	if err := json.Unmarshal(rawCall(t, dst, "POST", "/v1/backups/import", sealed, 201), &im); err != nil {
		t.Fatal(err)
	}
	if im.Kind != backup.KindImported || !strings.Contains(im.From, m.ID) {
		t.Fatalf("%+v", im)
	}
	if rawCall(t, dst, "POST", "/v1/backups/import", []byte("not an archive"), 422) == nil {
		t.Fatal("not an archive")
	}
	var v BackupView
	dst.json("GET", "/v1/backups/"+im.ID, nil, &v)
	if s := section(v, sectionSecrets); s.State != sectionSealed {
		t.Fatalf("%+v", v.Sections)
	}
	// The secrets need the passphrase, the right one.
	for pass, code := range map[string]int{"": 422, "wrong horse battery": 422} {
		if c := dst.json("POST", "/v1/backups/"+im.ID+"/restore", BackupRestore{Sections: []string{sectionSecrets, "hosts"}, Passphrase: pass}, nil); c != code {
			t.Fatalf("passphrase %q: %d", pass, c)
		}
	}
	if len(dst.a.Backups.List()) != 1 {
		t.Fatal("a refused restore made a snapshot")
	}
	var out BackupRestored
	req := BackupRestore{Sections: []string{sectionPolicies, sectionSecrets}, Passphrase: "correct horse battery"}
	if code := dst.json("POST", "/v1/backups/"+im.ID+"/restore", req, &out); code != 200 || out.Secrets != 2 {
		t.Fatalf("%d %+v", code, out)
	}
	if got := dst.a.Secrets.Values(); got[state.SecretAppriseKey] != "apprise-s3cret" || got[state.SecretGreyNoise] != "keep-me" {
		t.Fatalf("secrets %v", got)
	}
	if e, ok := dst.a.Tokens.Match(tok, time.Now()); !ok || e.Name != "grafana" {
		t.Fatal("the token does not work here")
	}
	if _, ok := dst.a.findRule("geo-only-shop"); !ok {
		t.Fatal("the rule did not come")
	}
	// The snapshot made before holds no secret.
	before, _ := dst.a.Backups.Open(out.Before)
	if _, ok := before.File(backup.SecretsPath); ok {
		t.Fatal("a before-restore snapshot with secrets")
	}
	_ = path
	// The audit log names what was set, never a value.
	var page audit.Page
	dst.call("GET", "/v1/audit?n=200", "admin", nil, &page)
	b, _ := json.Marshal(page)
	if bytes.Contains(b, []byte("apprise-s3cret")) || bytes.Contains(b, []byte("correct horse")) || !bytes.Contains(b, []byte(state.SecretAppriseKey)) {
		t.Fatalf("audit: %s", b)
	}
}

func rawCall(t *testing.T, e *env, method, path string, body []byte, want int) []byte {
	t.Helper()
	req, _ := http.NewRequest(method, e.admin.URL+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer admin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, data)
	}
	return data
}

// Secrets that would not all fit are refused before anything is written:
// no rule, no token, no snapshot.
func TestBackupSecretsFitFirst(t *testing.T) {
	src, _ := withBackups(t)
	src.a.Secrets, _ = state.NewSecrets("", nil)
	src.a.Tokens, _ = state.NewTokens("")
	for i := 0; i < 5; i++ {
		_, id, hash := state.NewToken()
		src.a.Tokens.Add(state.TokenEntry{ID: id, Name: "ci", Role: "viewer", Hash: hash})
	}
	src.call("POST", "/v1/policies", "admin", []byte(countryRule), nil)
	m, _ := src.a.Snapshot(backup.KindManual, "", "")
	sealed := rawCall(t, src, "POST", "/v1/backups/"+m.ID+"/export", []byte(`{"passphrase":"correct horse battery"}`), 200)

	dst, _ := withBackups(t)
	dst.a.Secrets, _ = state.NewSecrets("", nil)
	dst.a.Tokens, _ = state.NewTokens("")
	for i := 0; i < 197; i++ {
		_, id, hash := state.NewToken()
		dst.a.Tokens.Add(state.TokenEntry{ID: id, Name: "many", Role: "viewer", Hash: hash})
	}
	var im backup.Manifest
	json.Unmarshal(rawCall(t, dst, "POST", "/v1/backups/import", sealed, 201), &im)
	req := BackupRestore{Sections: []string{sectionPolicies, sectionSecrets}, Passphrase: "correct horse battery"}
	if code := dst.json("POST", "/v1/backups/"+im.ID+"/restore", req, nil); code != 422 {
		t.Fatalf("over the tokens' room: %d", code)
	}
	if len(dst.a.Tokens.List()) != 197 {
		t.Fatalf("tokens set before the refusal: %d", len(dst.a.Tokens.List()))
	}
	if _, ok := dst.a.findRule("geo-only-shop"); ok {
		t.Fatal("the rule was written before the refusal")
	}
	if len(dst.a.Backups.List()) != 1 {
		t.Fatal("a snapshot before a restore that did not happen")
	}
	// Without a place for them at all: refused too.
	dst.a.Tokens = nil
	if code := dst.json("POST", "/v1/backups/"+im.ID+"/restore", req, nil); code != 409 {
		t.Fatalf("no tokens kept: %d", code)
	}
}

// From the dashboard, a restore of what decides where its own host goes
// needs the host typed, and is undone unless the page confirms it through
// the new route; one of the rules only needs neither.
func TestBackupRestoreFromDashboard(t *testing.T) {
	e, path := withBackups(t)
	c := dashboardActions(t, e)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("# served\nhosts: [shop.example.com]\n")
	f.Close()
	e.a.Reload()
	m, err := e.a.Snapshot(backup.KindManual, "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(b), "hosts: [shop.example.com]", "hosts: [shop.example.com, blog.example.com]", 1)), 0o640)
	e.a.Reload()
	if code, b := c.do("GET", "/api/backups", "", nil); code != 200 || !strings.Contains(b, m.ID) {
		t.Fatalf("list: %d %s", code, b)
	}
	restore := func(body string) (int, string) { return c.do("POST", "/api/backups/"+m.ID+"/restore", body, nil) }
	if code, b := restore(`{"sections":["hosts"]}`); code != 428 || !strings.Contains(b, `"confirm": "`+dashHost+`"`) {
		t.Fatalf("unconfirmed: %d %s", code, b)
	}
	fileHas(t, path, "blog.example.com")
	var out BackupRestored
	code, body := restore(`{"sections":["hosts"],"confirm":"` + dashHost + `"}`)
	if code != 200 || json.Unmarshal([]byte(body), &out) != nil || out.Revert == "" {
		t.Fatalf("confirmed: %d %s", code, body)
	}
	fileLacks(t, path, "blog.example.com")
	timeOut(t, e.a, out.Revert) // not confirmed through it: back as it was
	if !waitFor(func() bool {
		b, _ := os.ReadFile(path)
		return strings.Contains(string(b), "# served\nhosts: [shop.example.com, blog.example.com]\n")
	}) {
		t.Fatal("not confirmed through the new route, and not undone")
	}
	// Confirmed in time, it stays.
	code, body = restore(`{"sections":["hosts"],"confirm":"` + dashHost + `"}`)
	if code != 200 || json.Unmarshal([]byte(body), &out) != nil {
		t.Fatalf("again: %d %s", code, body)
	}
	if code, b := c.do("POST", "/api/routing/confirm/"+out.Revert, "", nil); code != 204 {
		t.Fatalf("confirm: %d %s", code, b)
	}
	if pending(e.a, out.Revert) != nil {
		t.Fatal("confirmed, and still to be undone")
	}
	fileLacks(t, path, "blog.example.com")
	// The rules decide nothing of where the host goes.
	if code, b := restore(`{"sections":["policies/"]}`); code != 200 {
		t.Fatalf("rules: %d %s", code, b)
	}
	// A page of another site may not restore.
	if code, _ := c.do("POST", "/api/backups/"+m.ID+"/restore", `{"sections":["hosts"],"confirm":"`+dashHost+`"}`, func(r *http.Request) {
		r.Header.Set("Origin", "https://evil.example")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	}); code != 403 {
		t.Fatalf("cross-site: %d", code)
	}
}

// The dashboard exports by POST: a browser's GET of its own page carries
// no Origin, and a change of the dashboard's needs one. Without a
// passphrase it is the archive as kept.
func TestBackupExportFromDashboard(t *testing.T) {
	e, _ := withBackups(t)
	c := dashboardActions(t, e)
	m, err := e.a.Snapshot(backup.KindManual, "", "")
	if err != nil {
		t.Fatal(err)
	}
	code, body := c.do("POST", "/api/backups/"+m.ID+"/export", `{"passphrase":""}`, nil)
	if code != 200 {
		t.Fatalf("as kept: %d %s", code, body)
	}
	snap, err := backup.Read(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.File(backup.SecretsPath); ok {
		t.Fatal("secrets in an export without a passphrase")
	}
	if code, _ := c.do("POST", "/api/backups/"+m.ID+"/export", ``, nil); code != 200 {
		t.Fatalf("an empty body: %d", code)
	}
	if code, _ := c.do("GET", "/api/backups/"+m.ID+"/export", "", nil); code == 200 {
		t.Fatal("the dashboard still exports by GET")
	}
}

// The search for agents over the admin API: the hosts' indexes, and a
// crawl asked for.
func TestAgentSearchAPI(t *testing.T) {
	e := setup(t)
	var st []agentsearch.Status
	if code := e.call("GET", "/v1/agent-search", "reader", nil, &st); code != 200 || len(st) != 0 {
		t.Fatalf("%d %+v", code, st)
	}
	svc := &agentsearch.Service{Dir: t.TempDir()}
	svc.Configure([]string{"docs.example.com"}, agentsearch.Options{}, time.Hour, "https")
	e.a.Edge.AgentSearch = svc
	if code := e.call("GET", "/v1/agent-search", "reader", nil, &st); code != 200 || len(st) != 1 || st[0].Host != "docs.example.com" {
		t.Fatalf("%d %+v", code, st)
	}
	if code := e.call("POST", "/v1/agent-search/docs.example.com/crawl", "reader", nil, nil); code != 403 {
		t.Fatalf("a reader asked for a crawl: %d", code)
	}
	if code := e.call("POST", "/v1/agent-search/docs.example.com/crawl", "admin", nil, nil); code != 202 {
		t.Fatalf("%d", code)
	}
	if code := e.call("POST", "/v1/agent-search/other.example.com/crawl", "admin", nil, nil); code != 404 {
		t.Fatalf("%d", code)
	}
}

// The AI agents block: a host's switches written into tempeh.yaml, one
// named by "*" or a *.domain left to the file.
func TestAgentsSwitches(t *testing.T) {
	e := setupWith(t, "hosts: [docs.example.com, shop.example.com]\nmarkdown: {hosts: [\"*.example.org\"]}\n")
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	var rep AgentsReport
	code, body := c.do("GET", "/api/agents", "", nil)
	if code != 200 || json.Unmarshal([]byte(body), &rep) != nil || len(rep.Hosts) != 3 {
		t.Fatalf("%d %s", code, body)
	}
	if code, b := c.do("POST", "/api/agents/docs.example.com", `{"markdown":true,"search":true}`, nil); code != 204 {
		t.Fatalf("%d %s", code, b)
	}
	fileHas(t, path, "markdown:\n  hosts:\n    - '*.example.org'\n    - docs.example.com\n")
	fileHas(t, path, "agent_search:\n  hosts:\n    - docs.example.com")
	_, body = c.do("GET", "/api/agents", "", nil)
	json.Unmarshal([]byte(body), &rep)
	for _, h := range rep.Hosts {
		if h.Host == "docs.example.com" && (!h.Markdown || !h.Search || h.MarkdownBy != "") {
			t.Fatalf("%+v", h)
		}
	}
	if code, _ := c.do("POST", "/api/agents/docs.example.com", `{"markdown":false,"search":false}`, nil); code != 204 {
		t.Fatal(code)
	}
	fileLacks(t, path, "docs.example.com\n")
	fileLacks(t, path, "- docs.example.com")
	// Named by a *.domain: its own switch cannot take it out.
	if code, b := c.do("POST", "/api/agents/blog.example.org", `{"markdown":false}`, nil); code != 409 || !strings.Contains(b, "*.example.org") {
		t.Fatalf("%d %s", code, b)
	}
	// A search crawls a name, not a *.domain.
	if code, _ := c.do("POST", "/api/agents/*.example.org", `{"search":true}`, nil); code != 400 {
		t.Fatal(code)
	}
}
