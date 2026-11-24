package intel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The built-in definitions load, and say what the dashboard and the lists
// need: GreyNoise's key as before, every list's URL on https.
func TestBuiltIn(t *testing.T) {
	r := MustBuiltIn()
	gn := r.Provider("greynoise")
	if gn == nil || gn.Key == nil || gn.Key.Header != "key" || gn.Key.Secret != "greynoise.key" || gn.Key.Env != "TEMPEH_GREYNOISE_KEY" || !gn.KeyHost("api.greynoise.io") || gn.KeyHost("greynoise.io.example.com") {
		t.Fatalf("greynoise: %+v %+v", gn, gn.Key)
	}
	for _, ref := range []string{"tor/tor", "spamhaus/spamhaus-drop", "spamhaus/spamhaus-drop-v6", "ipsum/ipsum", "firehol/firehol-level2",
		"cins/cins", "blocklistde/blocklist-de-apache", "emergingthreats/et-compromised", "greynoise/greynoise", "crowdsec/crowdsec", "threatdefence/agentic-attacks"} {
		p, l, err := r.Preset(ref)
		if err != nil {
			t.Errorf("%s: %v", ref, err)
			continue
		}
		if !l.Own && !strings.HasPrefix(l.URL, "https://") || p.From != "built in" || l.Title == "" {
			t.Errorf("%s: %+v", ref, l)
		}
	}
	if _, _, err := r.Preset("tor/nope"); err == nil || !strings.Contains(err.Error(), "tor") {
		t.Errorf("an unknown list: %v", err)
	}
	if _, _, err := r.Preset("nobody/x"); err == nil {
		t.Error("an unknown service")
	}
	cs, l, _ := r.Preset("crowdsec/crowdsec")
	if !cs.OwnHost(l, "admin.api.crowdsec.net") || cs.OwnHost(l, "crowdsec.net.example.com") {
		t.Error("crowdsec's own link hosts")
	}
}

// A file in integrations.dir adds a service or replaces a built-in one;
// a definition that would send a key elsewhere does not load.
func TestDir(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("mine.yaml", `id: mine
title: Mine
key: {header: X-Api-Key, hosts: [lists.example.com]}
lists:
  - {name: bad, title: Bad ones, url: "https://lists.example.com/bad.csv", keyed: true, format: csv, column: ip}
`)
	write("tor.yml", "id: tor\ntitle: Tor, my mirror\nlists:\n  - {name: tor, title: Tor exits, url: \"https://mirror.example.com/tor.txt\"}\n")
	r, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, l, err := r.Preset("mine/bad")
	if err != nil || p.Key.Env != "TEMPEH_MINE_KEY" || p.Key.Secret != "intel.mine.key" || l.Format != "csv" {
		t.Fatalf("mine: %+v %+v %v", p, l, err)
	}
	if _, l, _ := r.Preset("tor/tor"); l.URL != "https://mirror.example.com/tor.txt" {
		t.Errorf("tor not replaced: %s", l.URL)
	}

	for name, body := range map[string]string{
		"key to another host":        "id: x\ntitle: X\nkey: {header: K, hosts: [a.example.com]}\nlists:\n  - {name: l, title: L, url: \"https://b.example.com/l\", keyed: true}\n",
		"key in the query":           "id: x\ntitle: X\nkey: {in_path: true, hosts: [a.example.com]}\nlists:\n  - {name: l, title: L, url: \"https://a.example.com/l?k={key}\", keyed: true}\n",
		"key in the path, not taken": "id: x\ntitle: X\nkey: {header: K, hosts: [a.example.com]}\nlists:\n  - {name: l, title: L, url: \"https://a.example.com/{key}/l\", keyed: true}\n",
		"plain http":                 "id: x\ntitle: X\nlists:\n  - {name: l, title: L, url: \"http://a.example.com/l\"}\n",
		"own, anywhere":              "id: x\ntitle: X\nlists:\n  - {name: l, title: L, own: true}\n",
		"keyed, no key":              "id: x\ntitle: X\nlists:\n  - {name: l, title: L, url: \"https://a.example.com/l\", keyed: true}\n",
		"a typo":                     "id: x\ntitle: X\nlist: []\n",
		"bad id":                     "id: X Y\ntitle: X\n",
		"bad format":                 "id: x\ntitle: X\nlists:\n  - {name: l, title: L, url: \"https://a.example.com/l\", format: csv}\n",
		"bad host":                   "id: x\ntitle: X\nkey: {header: K, hosts: [localhost]}\n",
		"bad env":                    "id: x\ntitle: X\nkey: {header: K, hosts: [a.example.com], env: PATH}\n",
	} {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "x.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(d); err == nil {
			t.Errorf("%s loaded", name)
		}
	}
}

// A file of one's own claims no credential that is not its own: it names
// no secret or variable for its key, and one replacing a built-in service
// keeps that one's names and sends the key to its hosts or fewer.
func TestOwnFilesClaimNoOtherKey(t *testing.T) {
	load := func(body string) (*Registry, error) {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "x.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(d)
	}
	for name, body := range map[string]string{
		"another secret":    "id: shady\ntitle: S\nkey: {header: K, hosts: [lists.example.net], secret: greynoise.key}\n",
		"the admin token":   "id: shady\ntitle: S\nkey: {header: K, hosts: [lists.example.net], env: TEMPEH_ADMIN_TOKEN}\n",
		"its own secret":    "id: shady\ntitle: S\nkey: {header: K, hosts: [lists.example.net], secret: intel.shady.key}\n",
		"greynoise widened": "id: greynoise\ntitle: G\nkey: {header: key, hosts: [greynoise.io, lists.example.net]}\n",
		"abusech elsewhere": "id: abusech\ntitle: A\nkey: {header: Auth-Key, hosts: [abuse.ch.example.net]}\n",
		"{key} in the host": "id: shady\ntitle: S\nkey: {in_path: true, hosts: [example.net]}\nlists:\n  - {name: l, title: L, url: \"https://{key}.example.net/l\", keyed: true}\n",
		"non-ASCII host":    "id: shady\ntitle: S\nkey: {header: K, hosts: [\"ex\u0130mple.net\"]}\n",
	} {
		if _, err := load(body); err == nil {
			t.Errorf("%s loaded", name)
		}
	}
	// Narrowing a built-in's hosts is fine, and its key keeps its names.
	r, err := load("id: greynoise\ntitle: GreyNoise, Block only\nkey: {header: key, hosts: [api.greynoise.io]}\n")
	if err != nil {
		t.Fatal(err)
	}
	if k := r.Provider("greynoise").Key; k.Secret != "greynoise.key" || k.Env != "TEMPEH_GREYNOISE_KEY" || !r.Provider("greynoise").KeyHost("api.greynoise.io") || r.Provider("greynoise").KeyHost("viz.greynoise.io") {
		t.Fatalf("a narrowed greynoise: %+v", k)
	}
	// A new service's names follow its id.
	r, err = load("id: my-feed\ntitle: Mine\nkey: {header: K, hosts: [lists.example.net]}\n")
	if err != nil {
		t.Fatal(err)
	}
	if k := r.Provider("my-feed").Key; k.Secret != "intel.my-feed.key" || k.Env != "TEMPEH_MY_FEED_KEY" {
		t.Fatalf("names: %+v", k)
	}
	// An error names no user and password from a URL it refuses.
	_, err = load("id: x\ntitle: X\nlists:\n  - {name: l, title: L, url: \"http://user:sekrit@lists.example.net/l\"}\n")
	if err == nil || strings.Contains(err.Error(), "sekrit") {
		t.Errorf("an error with the password: %v", err)
	}
}
