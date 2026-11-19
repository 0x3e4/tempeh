package api

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/state"
)

// Address lists added and removed on the dashboard go into tempeh.yaml and
// are taken up at once; what a list may be is checked as in the file, and a
// list's address goes nowhere a route set there may not.
func TestFeedsOnTheDashboard(t *testing.T) {
	e := setup(t)
	var audit syncBuffer
	e.a.Log = slog.New(slog.NewJSONHandler(&audit, nil))
	e.a.Edge.Feeds = feed.New(nil, time.Hour, "", nil)
	e.a.Secrets, _ = state.NewSecrets("", nil)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	names := func() []string {
		var out []string
		for _, s := range e.a.Edge.Feeds.Sources() {
			out = append(out, s.Name)
		}
		return out
	}

	if code, b := c.do("POST", "/api/feeds", `{"name":"tor","url":"https://check.torproject.org/torbulkexitlist"}`, nil); code != 200 {
		t.Fatalf("add: %d %s", code, b)
	}
	fileHas(t, path, "name: tor")
	fileHas(t, path, "url: https://check.torproject.org/torbulkexitlist")
	if got := names(); len(got) != 1 || got[0] != "tor" {
		t.Fatalf("taken up: %v", got)
	}
	if code, _ := c.do("POST", "/api/feeds", `{"name":"tor","url":"https://example.com/other"}`, nil); code != 409 {
		t.Errorf("the same name twice: %d", code)
	}
	for body, want := range map[string]string{
		`{"name":"plain","url":"http://example.com/list"}`:  "https://",
		`{"name":"disk","url":""}`:                          "set url or file",
		`{"name":"Bad Name","url":"https://example.com/l"}`: "lowercase",
		`{"name":"self","url":"https://127.0.0.1:9000/x"}`:  "loopback",
		`{"name":"meta","url":"https://169.254.169.254/x"}`: "metadata",
	} {
		if code, b := c.do("POST", "/api/feeds", body, nil); code != 400 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s", body, code, b)
		}
	}

	// A link with a key of its own in it: the link is a secret, and the
	// list as tempeh.yaml, the list and the audit log have it is without.
	if code, b := c.do("POST", "/api/feeds", `{"name":"paid","url":"https://lists.example.com/drop.txt?key=hunter2"}`, nil); code != 200 {
		t.Fatalf("add with a key: %d %s", code, b)
	}
	fileLacks(t, path, "hunter2")
	fileHas(t, path, "url_secret: true")
	if got := e.a.Secrets.Values()[state.SecretFeedURL+"paid"]; got != "https://lists.example.com/drop.txt?key=hunter2" {
		t.Fatalf("the secret: %q", got)
	}
	code, b := c.do("GET", "/api/feeds", "", nil)
	var rep FeedsReport
	if code != 200 || json.Unmarshal([]byte(b), &rep) != nil || !rep.Writes || len(rep.Lists) != 2 ||
		rep.Lists[1].URL != "https://lists.example.com/drop.txt" || strings.Contains(b, "hunter2") {
		t.Fatalf("list: %d %s", code, b)
	}

	if code, _ := c.do("DELETE", "/api/feeds/paid", "", nil); code != 204 {
		t.Fatalf("remove: %d", code)
	}
	fileLacks(t, path, "lists.example.com")
	if _, ok := e.a.Secrets.Values()[state.SecretFeedURL+"paid"]; ok {
		t.Error("the link stayed after the list went")
	}
	if got := names(); len(got) != 1 || got[0] != "tor" {
		t.Errorf("after removing paid: %v", got)
	}
	// A GreyNoise Block list: the key goes in a header from tempeh's keys,
	// so neither the URL nor tempeh.yaml holds it, and only to greynoise.io.
	if code, b := c.do("POST", "/api/feeds", `{"name":"greynoise","url":"https://api.greynoise.io/v3/blocklist/abc","key":"greynoise"}`, nil); code != 200 {
		t.Fatalf("greynoise list: %d %s", code, b)
	}
	fileHas(t, path, "key: greynoise")
	if code, b := c.do("GET", "/api/feeds", "", nil); code != 200 || !strings.Contains(b, `"key": "greynoise"`) {
		t.Errorf("the list names its key: %s", b)
	}
	for body, want := range map[string]string{
		`{"name":"gn-other","url":"https://lists.example.com/l","key":"greynoise"}`:           "greynoise.io only",
		`{"name":"gn-inurl","url":"https://api.greynoise.io/l?key=sekrit","key":"greynoise"}`: "without a key",
		`{"name":"gn-what","url":"https://api.greynoise.io/l","key":"aws"}`:                   "no service of that name takes a key",
	} {
		if code, b := c.do("POST", "/api/feeds", body, nil); code != 400 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s", body, code, b)
		}
	}
	fileLacks(t, path, "sekrit")
	if code, _ := c.do("DELETE", "/api/feeds/greynoise", "", nil); code != 204 {
		t.Errorf("remove the greynoise list: %d", code)
	}

	// GreyNoise's other kind of link: its token in the path, no key.
	tokened := "https://api.greynoise.io/v3/workspaces/0b5c1a2e/blocklists/token/c2VrcmV0LXRva2Vu"
	if code, b := c.do("POST", "/api/feeds", `{"name":"gn-token","url":"`+tokened+`"}`, nil); code != 200 || strings.Contains(b, "c2VrcmV0") ||
		!strings.Contains(b, `"secret": true`) || !strings.Contains(b, "/blocklists/token/…") {
		t.Fatalf("a tokenized link: %d %s", code, b)
	}
	fileLacks(t, path, "c2VrcmV0")
	if src := e.a.Edge.Feeds.Sources(); src[len(src)-1].Name != "gn-token" || !src[len(src)-1].URLSecret || src[len(src)-1].Key != "" {
		t.Fatalf("taken up as %+v", src[len(src)-1])
	}
	if strings.Contains(audit.String(), "c2VrcmV0") || strings.Contains(audit.String(), "hunter2") {
		t.Errorf("a token in the audit log:\n%s", audit.String())
	}

	if code, _ := c.do("DELETE", "/api/feeds/nope", "", nil); code != 404 {
		t.Errorf("an unknown list: %d", code)
	}

	// Without a file tempeh writes, the lists are changed there.
	e.a.ConfigFile = nil
	if code, b := c.do("POST", "/api/feeds", `{"name":"spamhaus-drop","url":"https://www.spamhaus.org/drop/drop_v4.json"}`, nil); code != 409 || !strings.Contains(b, "feeds.lists") {
		t.Errorf("without a file: %d %s", code, b)
	}
}
