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
	if o.Mode != edgepush.ModeDryRun || o.Resync != 15*time.Minute || o.Cloudflare != (edgepush.Cloudflare{Account: id, List: id, Token: token}) ||
		o.Rules.MinTTL != 10*time.Minute || o.Rules.MaxEntries != 5000 || !slices.Equal(o.Rules.Sources, state.BanSources) {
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

	// Off, no source is asked for: the error for none says to set that.
	if c, err := loadIn(t, dir, "edge_push: {mode: off, sources: []}"); err != nil || c.EdgePush.On() {
		t.Fatalf("off, with no source: %v", err)
	}

	for want, text := range map[string]string{
		"on is not there yet":          "mode: on",
		"neither off nor dry_run":      "mode: push",
		"name at least one of":         "mode: dry_run, sources: []",
		`"feeds" is none of`:           "sources: [manual, feeds]",
		"min_ttl must be":              "min_ttl: 30s",
		"max_entries must be":          "max_entries: 0",
		"resync must be":               "resync: 1m",
		`edge_push.never: "office"`:    "never: [office]",
		"field nope":                   "nope: 1",
		"account_id":                   "mode: dry_run",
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
}
