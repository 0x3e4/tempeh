package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/state"
)

func TestEdgePushSettings(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return filepath.ToSlash(f)
	}
	token := "cfut_" + strings.Repeat("a1", 20)
	good := write("token", token+"\n")
	id := strings.Repeat("0a", 16)
	cf := func(account, list, file string) string {
		return "cloudflare: {account_id: '" + account + "', list_id: '" + list + "', token_file: '" + file + "'}"
	}

	// Off by default: nothing is read, nothing is handed on.
	c, err := loadIn(t, dir, "")
	if err != nil || c.EdgePush.On() || c.EdgePushOptions().On() || c.EdgePushOptions().Rules.Protected != nil {
		t.Fatalf("by default: %+v, %v", c, err)
	}
	// Off, what is set stays unread: a token file gone does not stop tempeh.
	if _, err := loadIn(t, dir, "edge_push: {mode: off, "+cf("x", "", "/nowhere")+"}"); err != nil {
		t.Fatalf("off: %v", err)
	}

	c, err = loadIn(t, dir, "trusted_proxies: [cloudflare, 198.51.100.7]\nkernel: {never_escalate: [8.8.8.0/24]}\n"+
		"edge_push: {mode: dry_run, never: [9.9.9.9, '2001:db8:1::/48'], "+cf(id, id, good)+"}")
	if err != nil {
		t.Fatal(err)
	}
	o := c.EdgePushOptions()
	if o.Mode != edgepush.ModeDryRun || o.Resync != 15*time.Minute || o.MaxAdds != 500 || o.List != (edgepush.List{CDN: edgepush.Cloudflare, Account: id, ID: id, Token: token}) ||
		o.Rules.MinTTL != 30*time.Minute || o.Rules.MaxEntries != 5000 || !slices.Equal(o.Rules.Sources, state.BanSources) {
		t.Fatalf("defaults: %+v", o)
	}
	for _, p := range []string{"198.51.100.7/32", "8.8.8.0/24", "9.9.9.9/32", "2001:db8:1::/48", "173.245.48.0/20"} {
		if !slices.Contains(o.Rules.Protected, netip.MustParsePrefix(p)) {
			t.Errorf("%s is not protected", p)
		}
	}
	for name, ranges := range BuiltInRanges() { // trusted or not
		if !slices.Contains(o.Rules.Protected, ranges[0]) {
			t.Errorf("%s is not protected", name)
		}
	}
	if !reflect.DeepEqual(o, c.EdgePushOptions()) {
		t.Error("the same settings give different options: the plan is made anew each time")
	}

	c, err = loadIn(t, dir, "edge_push: {mode: dry_run, sources: [manual], min_ttl: 1h, max_entries: 10, resync: 5m, "+cf(id, id, good)+"}")
	if err != nil || !slices.Equal(c.EdgePush.Sources, []string{"manual"}) || c.EdgePush.MaxEntries != 10 {
		t.Fatalf("%+v, %v", c, err)
	}

	// Off, the token is still read if it can be: what is left at the CDN is
	// taken off with it.
	c, err = loadIn(t, dir, "edge_push: {mode: off, "+cf(id, id, good)+"}")
	if err != nil || c.EdgePush.On() || c.EdgePushOptions().List.Token != token {
		t.Fatalf("off, with a token: %v", err)
	}
	for _, file := range []string{"/nowhere", write("bad", "s3cret")} {
		if c, err := loadIn(t, dir, "edge_push: {mode: off, "+cf(id, id, file)+"}"); err != nil || c.EdgePush.Cloudflare.Token != "" {
			t.Fatalf("off, with a token that is none: %v", err)
		}
	}

	// On takes a place where the workers keep what they put on the list.
	on := "edge_push: {mode: on, max_adds_per_hour: 100, resync: 1h, " + cf(id, id, good) + "}"
	if _, err := loadIn(t, dir, on); err == nil || !strings.Contains(err.Error(), "state.bans_file") {
		t.Fatalf("on, with nowhere to keep it: %v", err)
	}
	for _, where := range []string{"state: {bans_file: '" + filepath.ToSlash(filepath.Join(dir, "bans.json")) + "'}\n", "cluster: {node: a, redis: {url: 'redis://redis.example.com:6379'}}\n"} {
		if c, err := loadIn(t, dir, where+on); err != nil || c.EdgePushOptions().Mode != edgepush.ModeOn || c.EdgePushOptions().MaxAdds != 100 {
			t.Fatalf("on, with %s: %v", where, err)
		}
	}

	// Off, no source is asked for: the error for none says to set that.
	if c, err := loadIn(t, dir, "edge_push: {mode: off, sources: []}"); err != nil || c.EdgePush.On() {
		t.Fatalf("off, with no source: %v", err)
	}

	for want, text := range map[string]string{
		"none of off, dry_run and on":  "mode: push",
		"resync must be at most 1h":    "mode: on, resync: 2h",
		"max_adds_per_hour must be":    "max_adds_per_hour: 0",
		"from 1 to 5000":               "max_adds_per_hour: 5001",
		"name at least one of":         "mode: dry_run, sources: []",
		`"feeds" is none of`:           "sources: [manual, feeds]",
		"min_ttl must be":              "min_ttl: 30s",
		"max_entries must be":          "max_entries: 0",
		"resync must be":               "resync: 1m",
		`edge_push.never: "office"`:    "never: [office]",
		"field nope":                   "nope: 1",
		"edge_push.fastly (service_id": "mode: dry_run",
		"account_id":                   "mode: dry_run, " + cf("me@example.com", id, good),
		"list_id":                      "mode: dry_run, " + cf(id, "tempeh_blocks", good),
		"token_file is missing":        "mode: dry_run, " + cf(id, id, ""),
		"token_file: open":             "mode: dry_run, " + cf(id, id, filepath.ToSlash(filepath.Join(dir, "none"))),
		"Global API Key":               "mode: dry_run, " + cf(id, id, write("global", "cfk_"+strings.Repeat("s3cret", 7))),
		"not an API token of":          "mode: dry_run, " + cf(id, id, write("two", token+"\n"+token)),
		"token_file: not an API token": "mode: dry_run, " + cf(id, id, write("empty", "\n")),
	} {
		_, err := loadIn(t, dir, "edge_push: {"+text+"}")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", text, err, want)
		} else if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), token) {
			t.Errorf("the token is in the error: %v", err)
		}
	}

	// An ACL at Fastly: with room for a thousand entries.
	service, acl, ftoken := "SU1Z0isxPaozGVKXdv0eY", "6tUXdegLTf5BCig0zGFrU3", strings.Repeat("aB3-_", 6)+"xy"
	fgood := write("fastly", ftoken+"\n")
	fs := func(service, acl, file string) string {
		return "fastly: {service_id: '" + service + "', acl_id: '" + acl + "', token_file: '" + file + "'}"
	}
	c, err = loadIn(t, dir, "edge_push: {mode: dry_run, "+fs(service, acl, fgood)+"}")
	if err != nil {
		t.Fatal(err)
	}
	if o := c.EdgePushOptions(); o.List != (edgepush.List{CDN: edgepush.Fastly, Account: service, ID: acl, Token: ftoken}) || o.Rules.MaxEntries != 1000 || c.EdgePush.CDN() != "fastly" {
		t.Fatalf("%+v", o)
	}
	if c, err = loadIn(t, dir, "edge_push: {mode: dry_run, max_entries: 3000, "+fs(service, acl, fgood)+"}"); err != nil || c.EdgePush.MaxEntries != 3000 {
		t.Fatalf("more than the CDN has room for as a rule is up to the user: %v", err)
	}
	if c, err = loadIn(t, dir, "edge_push: {mode: off, "+fs(service, acl, fgood)+"}"); err != nil || c.EdgePushOptions().List.Token != ftoken {
		t.Fatalf("off, with a token: %v", err)
	}
	if c, err = loadIn(t, dir, "edge_push: {mode: off, "+fs(service, acl, "/nowhere")+"}"); err != nil || c.EdgePushOptions().List.Token != "" {
		t.Fatalf("off, with a token that is none: %v", err)
	}
	for want, text := range map[string]string{
		"at more than one CDN":  "mode: dry_run, " + cf(id, id, good) + ", " + fs(service, acl, fgood),
		"(cloudflare, fastly)":  "mode: off, " + cf(id, id, good) + ", " + fs(service, acl, fgood),
		"service_id":            "mode: dry_run, " + fs("www.example.com", acl, fgood),
		"acl_id":                "mode: dry_run, " + fs(service, "tempeh_blocks", fgood),
		"token_file is missing": "mode: dry_run, " + fs(service, acl, ""),
		"fastly.token_file: op": "mode: dry_run, " + fs(service, acl, "/nowhere"),
		"fastly.token_file: no": "mode: dry_run, " + fs(service, acl, write("short", "s3cret")),
		"max_entries must be":   "mode: dry_run, max_entries: 0, " + fs(service, acl, fgood),
		"max_entries must be f": "mode: dry_run, max_entries: -1, " + fs(service, acl, fgood),
	} {
		_, err := loadIn(t, dir, "edge_push: {"+text+"}")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", text, err, want)
		} else if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), ftoken) {
			t.Errorf("the token is in the error: %v", err)
		}
	}

	// IP sets of AWS WAF, of which the one for IPv6 may be left out.
	const (
		keyID, secret = "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		ofSet         = "arn:aws:wafv2:us-east-1:123456789012:global/ipset/"
		set4, set6    = "tempeh-v4/a1b2c3d4-5678-90ab-cdef-111111111111", "tempeh-v6/a1b2c3d4-5678-90ab-cdef-222222222222"
	)
	agood := write("aws", "[default]\naws_access_key_id = "+keyID+"\naws_secret_access_key = "+secret+"\n")
	aws := func(v4, v6, file string) string {
		return "aws_waf: {ipv4_set: '" + v4 + "', ipv6_set: '" + v6 + "', credentials_file: '" + file + "'}"
	}
	if c, err = loadIn(t, dir, "edge_push: {mode: dry_run, "+aws(ofSet+set4, ofSet+set6, agood)+"}"); err != nil {
		t.Fatal(err)
	}
	if o := c.EdgePushOptions(); o.List != (edgepush.List{CDN: "aws_waf", Account: "aws:us-east-1:123456789012:global", ID: set4 + "," + set6, Token: keyID + " " + secret}) || o.Rules.NoIPv6 || o.Rules.MaxEntries != 5000 || o.Rules.Room != 10000 {
		t.Fatalf("%+v", o)
	}
	if c, err = loadIn(t, dir, "edge_push: {mode: dry_run, "+aws(ofSet+set4, "", agood)+"}"); err != nil || c.EdgePushOptions().List.ID != set4 || !c.EdgePushOptions().Rules.NoIPv6 {
		t.Fatalf("without a set for IPv6: %v", err)
	}
	for file, token := range map[string]string{agood: keyID + " " + secret, "/nowhere": ""} {
		if c, err = loadIn(t, dir, "edge_push: {mode: off, "+aws(ofSet+set4, "", file)+"}"); err != nil || c.EdgePushOptions().List.Token != token || c.EdgePushOptions().List.ID != set4 {
			t.Fatalf("off, with %s: %v", file, err)
		}
	}
	if c, err = loadIn(t, dir, "edge_push: {mode: off, "+aws("tempeh-v4", "", agood)+"}"); err != nil || c.EdgePushOptions().List.Token != "" {
		t.Fatalf("off, with no ARN: %v", err)
	}
	for want, text := range map[string]string{
		"(fastly, aws_waf)":                      "mode: dry_run, " + fs(service, acl, fgood) + ", " + aws(ofSet+set4, "", agood),
		"(cloudflare, fastly, aws_waf)":          "mode: off, " + cf(id, id, good) + ", " + fs(service, acl, fgood) + ", " + aws(ofSet+set4, "", agood),
		"edge_push.aws_waf.ipv4_set is missing":  "mode: dry_run, " + aws("", ofSet+set6, agood),
		"edge_push.aws_waf.ipv6_set: \"x\"":      "mode: dry_run, " + aws(ofSet+set4, "x", agood),
		"credentials_file is missing":            "mode: dry_run, " + aws(ofSet+set4, "", ""),
		"aws_waf.credentials_file: open":         "mode: dry_run, " + aws(ofSet+set4, "", "/nowhere"),
		"credentials_file: aws_access_key_id is": "mode: dry_run, " + aws(ofSet+set4, "", write("noid", "aws_secret_access_key = "+secret)),
		"credentials_file: aws_secret_access_ke": "mode: dry_run, " + aws(ofSet+set4, "", write("nosecret", "aws_access_key_id = "+keyID+"\naws_secret_access_key = s3cret")),
	} {
		_, err := loadIn(t, dir, "edge_push: {"+text+"}")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", text, err, want)
		} else if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), secret) {
			t.Errorf("the key is in the error: %v", err)
		}
	}
}
