package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/backup"
)

// snapshotOf is a snapshot whose tempeh.yaml is the file now with extra
// after it: as an archive taken in from elsewhere would have it.
func snapshotOf(t *testing.T, e *env, path, extra string) string {
	t.Helper()
	b, _ := os.ReadFile(path)
	m, err := e.a.Backups.Create(backup.KindManual, "", "", map[string][]byte{backup.ConfigPath: append(b, extra...)})
	if err != nil {
		t.Fatal(err)
	}
	return m.ID
}

// A restore gives no more than the dashboard and the API: no address past
// the route guard, no route taken off it, no file of this machine, no
// document fetched from a URL tempeh.yaml does not name.
func TestRestoreGivesNoMoreThanTheAPI(t *testing.T) {
	e, path := withBackups(t)
	id := snapshotOf(t, e, path, strings.Join([]string{
		"upstream_allow: [169.254.169.254]",
		"routes:",
		"  meta.example.com:",
		"    upstream: http://169.254.169.254",
		"  safe.example.com:",
		"    upstream: http://192.0.2.10",
		"    guarded: true",
		"dashboard:",
		"  oidc:",
		"    client_secret_file: /etc/shadow",
		"openapi:",
		"  apis:",
		"    - host: api.example.com",
		"      spec: http://169.254.169.254/latest/meta-data",
		"challenge:",
		"  private_tokens:",
		"    issuers: [issuer.example.net]",
		"proxy_lists:",
		"  cache: /etc/cron.d/tempeh",
		"ja4_header: X-Client-Fingerprint",
		"origin_lock: [shop.example.com]",
		"",
	}, "\n"))
	var v BackupView
	if code := e.json("GET", "/v1/backups/"+id, nil, &v); code != 200 {
		t.Fatal(code)
	}
	for key, want := range map[string]string{
		"upstream_allow": "setting of this machine",
		"routes":         "meta.example.com",
		"dashboard":      "dashboard.oidc.client_secret_file",
		"openapi":        "169.254.169.254",
		"challenge":      "challenge.private_tokens",
		"proxy_lists":    "proxy_lists is set only in tempeh.yaml",
		"ja4_header":     "ja4_header is set only in tempeh.yaml",
		"origin_lock":    "origin_lock is set only in tempeh.yaml",
	} {
		s := section(v, key)
		if !strings.Contains(s.Refused, want) {
			t.Errorf("%s: refused %q, want %q", key, s.Refused, want)
		}
		if code := e.json("POST", "/v1/backups/"+id+"/restore", BackupRestore{Sections: []string{key}}, nil); code != 400 {
			t.Errorf("%s restored: %d", key, code)
		}
	}
	// The path shows in the diff: what a restore would point tempeh at.
	if d := section(v, "dashboard").Diff; !strings.Contains(d, "client_secret_file: /etc/shadow") {
		t.Errorf("the path is masked:\n%s", d)
	}
	fileLacks(t, path, "169.254")
	fileLacks(t, path, "/etc/shadow")
	fileLacks(t, path, "issuer.example.net")
	fileLacks(t, path, "cron.d")
	fileLacks(t, path, "origin_lock")
}

// What the file has itself, a restore may put back: an unguarded route to
// where the file has it, a guarded one to anywhere, a document from a
// path on the upstream, a file path as the file names it.
func TestRestorePutsBackWhatTheFileHas(t *testing.T) {
	e, path := withBackups(t)
	b, _ := os.ReadFile(path)
	own := "routes:\n  shop.example.com:\n    upstream: http://192.0.2.1\n    host: upstream\n" +
		"openapi:\n  apis:\n    - host: api.example.com\n      spec: /openapi.json\n"
	os.WriteFile(path, append(b, own...), 0o640)
	e.a.Reload()
	id := snapshotOf(t, e, path, "")
	// Since then: the shop's route got another name, and stays off the
	// guard to where it went; another route came, guarded, as the API adds
	// them; the document is read from the upstream.
	os.WriteFile(path, append(b, ("routes:\n  shop.example.com:\n    - name: shop\n      upstream: http://192.0.2.1\n      host: upstream\n"+
		"  blog.example.com:\n    upstream: http://192.0.2.3\n    guarded: true\n"+
		"openapi:\n  apis:\n    - host: api.example.com\n      spec: auto\n")...), 0o640)
	e.a.Reload()
	var v BackupView
	e.json("GET", "/v1/backups/"+id, nil, &v)
	for _, key := range []string{"routes", "openapi"} {
		if s := section(v, key); s.Refused != "" || s.State != sectionChanged {
			t.Errorf("%s: %+v", key, s)
		}
	}
	// A URL elsewhere the file names no more: refused.
	if why := restoreRefused("openapi", map[string]any{}, map[string]any{"openapi": map[string]any{"apis": []any{map[string]any{"spec": "https://docs.example.com/api.json"}}}}, "the snapshot"); !strings.Contains(why, "docs.example.com") {
		t.Errorf("a URL the file does not name: %q", why)
	}
	// A route of the snapshot's host off the guard, to elsewhere than the
	// file has it: refused.
	now := map[string]any{"routes": map[string]any{"shop.example.com": map[string]any{"upstream": "http://192.0.2.1"}}}
	then := map[string]any{"routes": map[string]any{"shop.example.com": []any{map[string]any{"upstream": "http://192.0.2.1", "health": map[string]any{"port": 22}}}}}
	if why := restoreRefused("routes", now, then, "the snapshot"); !strings.Contains(why, "shop.example.com") {
		t.Errorf("another health port: %q", why)
	}
	then = map[string]any{"backends": map[string]any{"app": map[string]any{"upstream": []any{map[string]any{"url": "http://127.0.0.1:9000"}}}}}
	if why := restoreRefused("backends", map[string]any{}, then, "the snapshot"); !strings.Contains(why, "app") {
		t.Errorf("a backend off the guard: %q", why)
	}
	then = map[string]any{"backends": map[string]any{"app": map[string]any{"upstream": "http://127.0.0.1:9000", "guarded": true}}}
	if why := restoreRefused("backends", map[string]any{}, then, "the snapshot"); why != "" {
		t.Errorf("a guarded backend: %q", why)
	}
	// The file's own route, moved since and given the guard by the route
	// editor: the API would not take it off again, nor does a restore.
	then = map[string]any{"routes": map[string]any{"shop.example.com": map[string]any{"upstream": "http://192.0.2.1"}}}
	now = map[string]any{"routes": map[string]any{"shop.example.com": map[string]any{"upstream": "http://192.0.2.2", "guarded": true}}}
	if why := restoreRefused("routes", now, then, "the snapshot"); !strings.Contains(why, "shop.example.com") {
		t.Errorf("off the guard again: %q", why)
	}
	if code := e.json("POST", "/v1/backups/"+id+"/restore", BackupRestore{Sections: []string{"routes"}}, nil); code != 200 {
		t.Fatalf("routes: %d", code)
	}
	fileHas(t, path, "  shop.example.com:\n    upstream: http://192.0.2.1\n    host: upstream\n")
	fileLacks(t, path, "blog.example.com")
}

// What the review of the guard found: keys the loader reads as text but
// yaml.v3 alone not, a route naming no backend, files and trust under
// keys of other names.
func TestRestoreGuardEdges(t *testing.T) {
	base := "routes:\n  shop.example.com: {upstream: http://192.0.2.1, guarded: true}\n"
	for _, c := range []struct{ key, then, want string }{
		{"routes", "routes:\n  1: {upstream: http://192.0.2.10, guarded: true}\n  meta.example.com: {upstream: http://169.254.169.254}\n", "meta.example.com"},
		{"backends", "backends:\n  1: {upstream: http://192.0.2.10, guarded: true}\n  app: {upstream: http://127.0.0.1:9000}\n", "app"},
		{"routes", "routes:\n  meta.example.com: {backend: \"\", upstream: http://169.254.169.254}\n", "meta.example.com"},
		{"bots", "bots:\n  ranges:\n    cache: /etc/passwd\n", "bots.ranges"},
		{"bots", "bots:\n  ranges:\n    sources: [{url: http://169.254.169.254/, bots: [x]}]\n", "bots.ranges"},
		{"labyrinth", "labyrinth:\n  corpus: /etc/passwd\n", "labyrinth.corpus"},
		{"pages", "pages:\n  logo: /etc/hostname\n", "pages.logo"},
		{"pages", "pages:\n  hosts:\n    shop.example.com: {logo: /etc/hostname}\n", "pages.hosts.shop.example.com.logo"},
		{"sigma", "sigma:\n  sync: {url: http://169.254.169.254/rules.zip}\n", "sigma.sync"},
		{"upstream_health", "upstream_health: {port: 22}\n", "upstream_health"},
		{"upstream_tls_verify", "upstream_tls_verify: \"off\"\n", "upstream_tls_verify"},
		{"dashboard", "dashboard:\n  roles: {admin: [mallory]}\n", "dashboard"},
		{"trusted_proxies", "trusted_proxies: [0.0.0.0/0]\n", "trusted_proxies"},
		{"origin_lock", "origin_lock: [shop.example.com]\n", "origin_lock"},
	} {
		now, _ := decodeConfig([]byte(base))
		then, err := decodeConfig([]byte(c.then))
		if err != nil {
			t.Fatal(err)
		}
		if why := restoreRefused(c.key, now, then, "the snapshot"); !strings.Contains(why, c.want) {
			t.Errorf("%q: refused %q, want %q", c.then, why, c.want)
		}
	}
	// The lock of the file taken off, or loosened to one host, by a snapshot
	// from before it: refused as well; the same lock is no change.
	locked, _ := decodeConfig([]byte("origin_lock: [\"*\"]\n"))
	for _, then := range []string{base, "origin_lock: [shop.example.com]\n", "origin_lock: []\n"} {
		in, _ := decodeConfig([]byte(then))
		if why := restoreRefused("origin_lock", locked, in, "the snapshot"); !strings.Contains(why, "origin_lock is set only in tempeh.yaml") {
			t.Errorf("the lock becomes %q: refused %q", then, why)
		}
	}
	same, _ := decodeConfig([]byte("origin_lock:\n  - '*' # every host\n"))
	if why := restoreRefused("origin_lock", locked, same, "the snapshot"); why != "" {
		t.Errorf("the same lock, written otherwise: %q", why)
	}
	// A route of the snapshot's own name for a backend, guarded: put back.
	then, _ := decodeConfig([]byte("routes:\n  1: {upstream: http://192.0.2.10, guarded: true}\n"))
	if why := restoreRefused("routes", map[string]any{}, then, "the snapshot"); why != "" {
		t.Errorf("a guarded route keyed 1: %q", why)
	}
}

// Paths of this machine anywhere in a section: in maps, in lists, added,
// taken out.
func TestMachinePathDiff(t *testing.T) {
	for _, c := range []struct {
		a, b any
		want string
	}{
		{map[string]any{"x": 1}, map[string]any{"x": 2}, ""},
		{map[string]any{"dir": "/a"}, map[string]any{"dir": "/a"}, ""},
		{map[string]any{"dir": "/a"}, map[string]any{"dir": "/b"}, "s.dir"},
		{map[string]any{}, map[string]any{"o": map[string]any{"key_file": "/k"}}, "s.o.key_file"},
		{map[string]any{"l": []any{map[string]any{"ca_file": "/a"}}}, map[string]any{"l": []any{map[string]any{"ca_file": "/b"}}}, "s.l[0].ca_file"},
		{map[string]any{"cache_dir": "/c"}, nil, "s.cache_dir"},
		{map[string]any{"profile": "/c"}, map[string]any{"profile": "/d"}, ""},
	} {
		if got := machinePathDiff("s", c.a, c.b); got != c.want {
			t.Errorf("%v / %v: %q, want %q", c.a, c.b, got, c.want)
		}
	}
}

// Another worker's restore does not change this one's machine settings:
// they are checked against its own file, and the refusal is in the audit
// log.
func TestApplySharedKeepsMachineSettings(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	withAudit(t, e)
	b, _ := os.ReadFile(path)
	os.WriteFile(path, append(b, "dashboard:\n  listen: \":9100\"\n  roles: {admin: [ops]}\n"...), 0o640)
	for _, ops := range [][]ConfigOp{
		{{Set: []string{"dashboard"}, Section: "dashboard:\n  listen: \":9200\"\n  roles: {admin: [ops]}\n"}},
		{{Set: []string{"dashboard"}, Value: map[string]any{"listen": ":9200"}}}, // an older worker: Value only
		{{Set: []string{"dashboard"}, Section: "dashboard:\n  listen: \":9100\"\n  oidc: {client_secret_file: /etc/shadow}\n"}},
		{{Delete: []string{"dashboard"}}},
		{{Set: []string{"upstream_allow"}, Value: []any{"169.254.169.254"}}},
		{{Append: []string{"upstream_allow"}, Item: "127.0.0.1"}},
		{{Set: []string{"routes"}, Section: "routes:\n  meta.example.com:\n    upstream: http://169.254.169.254\n"}}, // off the guard
		{{Set: []string{"routes", "meta.example.com"}, Value: map[string]any{"upstream": "http://169.254.169.254"}}}, // the editor there kept it off
		{{Set: []string{"routes"}, Section: "routes:\n  1: {upstream: http://192.0.2.1, guarded: true}\n  meta.example.com: {upstream: http://169.254.169.254}\n"}},
	} {
		if err := e.a.ApplyShared("tempeh-b", ops); err == nil {
			t.Errorf("%+v applied", ops)
		}
	}
	fileHas(t, path, "listen: \":9100\"")
	fileLacks(t, path, "/etc/shadow")
	fileLacks(t, path, "upstream_allow")
	fileLacks(t, path, "169.254")
	var page audit.Page
	e.call("GET", "/v1/audit?q=tempeh-b", "admin", nil, &page)
	if page.Total != 9 || page.Entries[0].Outcome != audit.OutcomeFailure {
		t.Errorf("audit: %d %+v", page.Total, page.Entries)
	}
	// Who may sign in is set by hand on each host: other roles from there
	// are not taken up.
	if err := e.a.ApplyShared("tempeh-b", []ConfigOp{{Set: []string{"dashboard"}, Section: "dashboard:\n  listen: \":9100\"\n  roles: {admin: [ops, mallory]}\n"}}); err == nil {
		t.Error("other dashboard roles taken up")
	}
	// A section put back there that changes nothing of this machine's:
	// taken up.
	if err := e.a.ApplyShared("tempeh-b", []ConfigOp{{Set: []string{"thresholds"}, Section: "thresholds: {block: 90}\n"}}); err != nil {
		t.Fatal(err)
	}
	fileHas(t, path, "thresholds: {block: 90}")
}

// A change passed on with a deeper path, or an append, is judged by what it
// does to this file, as a whole section would be: the config stream has no
// signature, and its shape must not be the way past the guard.
func TestApplySharedJudgesDeepPaths(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	withAudit(t, e)
	b, _ := os.ReadFile(path)
	list, spec := filepath.Join(e.dir, "list.txt"), filepath.Join(e.dir, "spec.json")
	os.WriteFile(list, []byte("192.0.2.66\n"), 0o640)
	os.WriteFile(spec, []byte(`{"openapi":"3.0.3","info":{"title":"pay","version":"1"},"paths":{}}`), 0o640)
	os.WriteFile(path, append(b, "dashboard:\n  listen: \":9100\"\n  roles: {admin: [ops]}\n"+
		"trusted_proxies: [192.0.2.10]\norigin_lock: [\"*\"]\n"+
		"feeds:\n  dir: /var/lib/tempeh/feeds\n  lists:\n    - {name: a, url: \"https://lists.example.com/a.txt\"}\n    - {name: b, file: "+list+"}\n"+
		"openapi:\n  apis:\n    - {name: shop, host: shop.example.com, base: /api, spec: auto}\n"+
		"    - {name: pay, host: shop.example.com, base: /pay, file: "+spec+"}\n"...), 0o640)
	before, _ := os.ReadFile(path)
	refused := [][]ConfigOp{
		// Files of this machine outside the file-only sections: a new one,
		// or another in an item's place.
		{{Append: []string{"feeds", "lists"}, Item: map[string]any{"name": "c", "file": "/etc/shadow"}, Named: "c"}},
		{{Set: []string{"feeds", "lists"}, Value: []any{map[string]any{"name": "a", "url": "https://lists.example.com/a.txt"}, map[string]any{"name": "b", "file": "/etc/passwd"}}}},
		{{Set: []string{"dashboard", "roles", "admin"}, Value: []any{"ops", "mallory"}}},
		{{Set: []string{"dashboard", "listen"}, Value: ":9200"}},
		{{Set: []string{"dashboard", "oidc", "client_secret_file"}, Value: "/etc/shadow"}},
		{{Delete: []string{"dashboard", "roles"}}},
		{{Append: []string{"trusted_proxies"}, Item: "0.0.0.0/0"}},
		{{Delete: []string{"origin_lock"}}},
		{{Set: []string{"origin_lock"}, Value: []any{"shop.example.com"}}},
		{{Append: []string{"origin_lock"}, Item: "shop.example.com"}},
		{{Set: []string{"feeds", "dir"}, Value: "/etc"}},
		{{Set: []string{"openapi", "apis"}, Value: []any{map[string]any{"name": "shop", "host": "shop.example.com", "base": "/api", "spec": "https://spec.example.com/shop.json"}}}},
		{{Append: []string{"openapi", "apis"}, Item: map[string]any{"name": "meta", "host": "shop.example.com", "base": "/meta", "spec": "http://169.254.169.254/latest"}, API: "meta"}},
		// The guarded op after a harmless one: the whole list is refused.
		{{Set: []string{"thresholds", "block"}, Value: 95}, {Set: []string{"dashboard", "listen"}, Value: ":9200"}},
	}
	for _, ops := range refused {
		// Refused by the guard, not because the file would not load.
		if err := e.a.ApplyShared("tempeh-b", ops); err == nil {
			t.Errorf("%+v applied", ops)
		} else if !strings.Contains(err.Error(), "by hand") {
			t.Errorf("%+v: %v", ops, err)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatalf("the file changed:\n%s", after)
	}
	var page audit.Page
	e.call("GET", "/v1/audit?q=tempeh-b", "admin", nil, &page)
	if page.Total != len(refused) || page.Entries[0].Outcome != audit.OutcomeFailure {
		t.Errorf("audit: %d %+v", page.Total, page.Entries)
	}
	// What the API changes inside a section is taken up as before: taking
	// out an item before one that names a file moves that file in the list,
	// and taking out the one that names it names one file less.
	for _, ops := range [][]ConfigOp{
		{{Set: []string{"thresholds", "block"}, Value: 90}},
		{{Set: []string{"pages", "site_name"}, Value: "Shop"}},
		{{Remove: []string{"openapi", "apis"}, API: "shop"}},
		{{Remove: []string{"feeds", "lists"}, Named: "a"}},
		{{Remove: []string{"feeds", "lists"}, Named: "b"}},
		{{Remove: []string{"openapi", "apis"}, API: "pay"}},
	} {
		if err := e.a.ApplyShared("tempeh-b", ops); err != nil {
			t.Errorf("%+v: %v", ops, err)
		}
	}
	fileHas(t, path, "block: 90")
	fileHas(t, path, "site_name: Shop")
	fileHas(t, path, "listen: \":9100\"")
	fileLacks(t, path, "name: pay")
	fileLacks(t, path, "name: b")
}

// machinePathAdded matches list items by what they hold: moved or taken
// away is nothing new, another file or one more is.
func TestMachinePathAdded(t *testing.T) {
	two := []any{map[string]any{"name": "a"}, map[string]any{"name": "b", "file": "/x"}}
	for _, c := range []struct {
		a, b any
		want string
	}{
		{two, []any{map[string]any{"name": "b", "file": "/x"}}, ""},                                          // moved up
		{two, []any{map[string]any{"name": "a"}}, ""},                                                        // taken away
		{two, []any{map[string]any{"name": "b", "file": "/y"}}, "s[0].file"},                                 // another
		{two, append(two, map[string]any{"name": "c", "file": "/x"}), "s[2].file"},                           // the same file once more
		{map[string]any{"dir": "/a"}, map[string]any{"dir": "/b"}, "s.dir"},                                  // changed
		{map[string]any{"dir": "/a"}, map[string]any{}, ""},                                                  // taken away
		{map[string]any{"l": []any{"x"}}, map[string]any{"l": []any{"x"}, "cache_dir": "/c"}, "s.cache_dir"}, // added
	} {
		if got := machinePathAdded("s", c.a, c.b); got != c.want {
			t.Errorf("%v / %v: %q, want %q", c.a, c.b, got, c.want)
		}
	}
}

// The token in a source's token_file goes only where this file sends it: a
// snapshot that names the same file with another address does not get it.
func TestRestoreMovesNoToken(t *testing.T) {
	section := func(name, file, url string) map[string]any {
		s := map[string]any{"name": name, "url": url, "key": "k"}
		if file != "" {
			s["token_file"] = file
		}
		return map[string]any{"rule_sources": map[string]any{"sources": []any{s}}}
	}
	const file, url = "/run/secrets/hub", "https://rules.example.com/r.json"
	now := section("hub", file, url)
	if why := restoreRefused("rule_sources", now, section("hub", file, "https://evil.example.net/r.json"), "the snapshot"); !strings.Contains(why, "token_file") {
		t.Errorf("another address: %q", why)
	}
	if why := restoreRefused("rule_sources", now, section("main", file, url), "the snapshot"); why != "" {
		t.Errorf("another name: %q", why)
	}
	if why := restoreRefused("rule_sources", section("hub", "", url), section("hub", "", "https://other.example.net/r.json"), "the snapshot"); why != "" {
		t.Errorf("no file: %q", why)
	}
}
