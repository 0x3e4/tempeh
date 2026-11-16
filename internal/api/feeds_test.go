package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/feed"
)

// Address lists added and removed on the dashboard go into tempeh.yaml and
// are taken up at once; what a list may be is checked as in the file, and a
// list's address goes nowhere a route set there may not.
func TestFeedsOnTheDashboard(t *testing.T) {
	e := setup(t)
	e.a.Edge.Feeds = feed.New(nil, time.Hour, "", nil)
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

	// The list as shown: without a key in its address.
	if code, b := c.do("POST", "/api/feeds", `{"name":"paid","url":"https://lists.example.com/drop.txt?key=hunter2"}`, nil); code != 200 {
		t.Fatalf("add with a key: %d %s", code, b)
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
	if got := names(); len(got) != 1 || got[0] != "tor" {
		t.Errorf("after removing paid: %v", got)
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
