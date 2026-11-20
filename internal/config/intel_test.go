package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/intel"
)

// A preset fills in what the list leaves out, from its definition; a key
// brings the hosts it may go to.
func TestResolveFeed(t *testing.T) {
	reg := intel.MustBuiltIn()
	resolve := func(s feed.Source) (feed.Source, error) {
		err := ResolveFeed(&s, reg)
		if err == nil {
			err = s.Check()
		}
		return s, err
	}
	tor, err := resolve(feed.Source{Preset: "tor/tor"})
	if err != nil || tor.Name != "tor" || tor.URL != "https://check.torproject.org/torbulkexitlist" || tor.Key != "" {
		t.Fatalf("tor: %+v %v", tor, err)
	}
	tf, err := resolve(feed.Source{Name: "tf", Preset: "abusech/threatfox"})
	if err != nil || tf.Key != "abusech" || tf.Rule == nil || !tf.Rule.InPath || tf.Rule.Header != "Auth-Key" ||
		tf.Rule.Env != "TEMPEH_ABUSECH_KEY" || tf.Format != "csv" || tf.Where["ioc_type"] != "ip:port" || !strings.Contains(tf.URL, "/{key}/") {
		t.Fatalf("threatfox: %+v %+v %v", tf, tf.Rule, err)
	}
	// What the list says itself wins.
	if own, err := resolve(feed.Source{Name: "u", Preset: "abusech/urlhaus", Format: "csv", Column: "url", Where: map[string]string{"url_status": "online"}}); err != nil || own.Where["url_status"] != "online" {
		t.Errorf("own format: %+v %v", own, err)
	}
	// GreyNoise Block: a token link signs itself in, any other takes the key.
	tok, err := resolve(feed.Source{Name: "gn", Preset: "greynoise/greynoise", URL: "https://api.greynoise.io/v3/workspaces/w/blocklists/token/abc"})
	if err != nil || tok.Key != "" {
		t.Errorf("token link: %+v %v", tok, err)
	}
	keyed, err := resolve(feed.Source{Name: "gn", Preset: "greynoise/greynoise", URL: "https://api.greynoise.io/v3/blocklist/abc"})
	if err != nil || keyed.Key != "greynoise" || keyed.Rule == nil || keyed.Rule.Header != "key" {
		t.Errorf("key link: %+v %v", keyed, err)
	}
	for name, s := range map[string]feed.Source{
		"own, no link":        {Name: "cs", Preset: "crowdsec/crowdsec"},
		"own, elsewhere":      {Name: "cs", Preset: "crowdsec/crowdsec", URL: "https://user:pw@lists.example.com/x"},
		"no such preset":      {Name: "x", Preset: "tor/nope"},
		"no such key":         {Name: "x", URL: "https://example.com/l", Key: "nobody"},
		"a key without hosts": {Name: "x", URL: "https://example.com/l", Key: "tor"}, // tor takes no key
	} {
		if _, err := resolve(s); err == nil {
			t.Errorf("%s passed", name)
		}
	}
}

// integrations.dir in tempeh.yaml: its definitions load with the
// configuration, and a broken one stops it, as a broken rule file does.
func TestIntegrationsDir(t *testing.T) {
	dir := t.TempDir()
	defs := filepath.Join(dir, "integrations")
	if err := os.Mkdir(defs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(defs, "mine.yaml"), []byte("id: mine\ntitle: Mine\nlists:\n  - {name: mine-bad, title: Bad, url: \"https://lists.example.com/bad.txt\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "tempeh.yaml")
	write := func(s string) {
		if err := os.WriteFile(cfgFile, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("upstream: http://127.0.0.1:8080\nintegrations: {dir: " + defs + "}\nfeeds:\n  every: 1h\n  lists:\n    - {preset: mine/mine-bad}\n")
	c, err := Load(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if l := c.Feeds.Lists; len(l) != 1 || l[0].Name != "mine-bad" || l[0].URL != "https://lists.example.com/bad.txt" || c.Services().Provider("mine") == nil {
		t.Fatalf("lists %+v", l)
	}
	if err := os.WriteFile(filepath.Join(defs, "broken.yaml"), []byte("id: broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfgFile); err == nil || !strings.Contains(err.Error(), "broken.yaml") {
		t.Errorf("a broken definition: %v", err)
	}
}

// A definition's own URL takes its key whatever query it has; what a list
// leaves out of the format comes from the preset field by field; a key
// pasted into key: is never quoted; a link of one's own carries its hosts.
func TestResolveFeedDetails(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "q.yaml"), []byte(`id: queried
title: Q
key: {header: X-Api-Key, hosts: [lists.example.net]}
lists:
  - {name: q, title: Q, url: "https://lists.example.net/export?format=csv&days=1", keyed: true, format: csv, column: ip, where: {kind: c2}}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := intel.Load(d)
	if err != nil {
		t.Fatal(err)
	}
	q := feed.Source{Preset: "queried/q"}
	if err := ResolveFeed(&q, reg); err != nil || q.Key != "queried" || q.Rule == nil || q.Rule.Header != "X-Api-Key" {
		t.Fatalf("a definition URL with a query lost its key: %+v %v", q, err)
	}
	// One field of the format set: the rest from the preset.
	part := feed.Source{Preset: "queried/q", Column: "address"}
	if err := ResolveFeed(&part, reg); err != nil || part.Format != "csv" || part.Column != "address" || part.Where["kind"] != "c2" {
		t.Fatalf("a partial format: %+v %v", part, err)
	}
	// Another way of reading it altogether: nothing from the preset.
	lines := feed.Source{Preset: "queried/q", Format: "lines"}
	if err := ResolveFeed(&lines, reg); err != nil || lines.Column != "" || lines.Where != nil {
		t.Fatalf("lines: %+v %v", lines, err)
	}
	pasted := feed.Source{Name: "x", URL: "https://lists.example.net/l", Key: "9f8E7d6C5b4A-sekrit"}
	if err := ResolveFeed(&pasted, reg); err == nil || strings.Contains(err.Error(), "sekrit") {
		t.Errorf("a pasted key: %v", err)
	}
	own := feed.Source{Name: "cs", Preset: "crowdsec/crowdsec", URL: "https://user:pw@admin.api.crowdsec.net/x"}
	if err := ResolveFeed(&own, reg); err != nil || strings.Join(own.Hosts, " ") != "crowdsec.net" {
		t.Errorf("own link hosts: %+v %v", own, err)
	}
}

// lookups: names services with a lookup only, within bounds.
func TestLookupsSection(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "tempeh.yaml")
	for body, ok := range map[string]bool{
		"lookups: {internetdb: {enabled: true}}":                true,
		"lookups: {abuseipdb: {enabled: true, daily_limit: 0}}": true,
		"lookups: {tor: {enabled: true}}":                       false, // no lookup
		"lookups: {nobody: {enabled: true}}":                    false,
		"lookups: {ipapi: {daily_limit: -1}}":                   false,
		"lookups: {ipapi: {cache: 1s}}":                         false,
		"lookups: {internetdb: {enabled: true, typo: 1}}":       false,
	} {
		if err := os.WriteFile(f, []byte("upstream: http://127.0.0.1:8080\n"+body+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(f); (err == nil) != ok {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// reports.abuseipdb: dry run unless it says otherwise, limits within
// AbuseIPDB's, categories by name or number, patterns and tags.
func TestReportsSection(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "tempeh.yaml")
	for body, ok := range map[string]bool{
		"reports: {abuseipdb: {enabled: true}}":                                                         true,
		"reports: {abuseipdb: {enabled: true, dry_run: false, daily_limit: 0}}":                         true,
		"reports: {abuseipdb: {rules: {sigma-*: [web_app_attack], tag:attack.t1190: [21], quiet: []}}}": true,
		"reports: {abuseipdb: {daily_limit: 60000}}":                                                    false,
		"reports: {abuseipdb: {cooldown: 1m}}":                                                          false,
		"reports: {abuseipdb: {rules: {x: [evil]}}}":                                                    false,
		"reports: {abuseipdb: {rules: {\"[\": [hacking]}}}":                                             false,
		"reports: {abuseipdb: {rules: {\"tag:\": [hacking]}}}":                                          false,
		"reports: {abuseipdb: {comment: \"a\\tb\"}}":                                                    false,
		"reports: {abuseipdb: {typo: 1}}":                                                               false,
	} {
		if err := os.WriteFile(f, []byte("upstream: http://127.0.0.1:8080\n"+body+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(f)
		if (err == nil) != ok {
			t.Errorf("%s: %v", body, err)
		}
		if err == nil && body == "reports: {abuseipdb: {enabled: true}}" && (!c.Reports.AbuseIPDB.Dry() || c.Reports.AbuseIPDB.Limit() != 50) {
			t.Errorf("defaults: %+v", c.Reports.AbuseIPDB)
		}
	}
}
