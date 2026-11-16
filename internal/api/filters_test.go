package api

import (
	"net/url"
	"slices"
	"testing"

	"github.com/0x3e4/tempeh/internal/events"
)

// The lists on the overview pick their decisions: an MCP call, a bot with
// whether its claim held, a client category and a response class.
func TestEventFilterLists(t *testing.T) {
	tool := event("tool", "203.0.113.7", "/mcp", 0, "allow", 200)
	tool.Request.MCP.Endpoint, tool.Request.MCP.Kind = "docs", "message"
	tool.Request.MCP.Methods, tool.Request.MCP.Tools = []string{"tools/call"}, []string{"search"}
	tool.Request.Client.Category = "ai_agent"
	list := event("list", "203.0.113.8", "/mcp", 0, "allow", 200)
	list.Request.MCP.Endpoint, list.Request.MCP.Kind, list.Request.MCP.Methods = "docs", "message", []string{"tools/list"}
	real := event("real", "192.0.2.1", "/", 0, "allow", 200)
	real.Request.Client.Bot, real.Request.Client.Category = "ClaudeBot", "ai_crawler"
	real.Request.Client.BotVerified, real.Request.Client.Verifiable = true, true
	fake := event("fake", "198.51.100.9", "/", 0, "block", 403)
	fake.Request.Client.Bot, fake.Request.Client.Category, fake.Request.Client.Verifiable = "ClaudeBot", "ai_crawler", true
	meta := event("meta", "198.51.100.10", "/robots.txt", 0, "allow", 404)
	meta.Request.Client.Bot, meta.Request.Client.Category = "meta-externalagent", "ai_crawler"
	all := []events.Event{tool, list, real, fake, meta}

	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"mcp=docs", []string{"tool", "list"}},
		{"mcp=" + url.QueryEscape("docs: tools/call search"), []string{"tool"}},
		{"mcp=" + url.QueryEscape("docs: tools/list"), []string{"list"}},
		{"mcp=other", nil},
		{"bot=claudebot", []string{"real", "fake"}},
		{"bot=ClaudeBot&verified=yes", []string{"real"}},
		{"bot=ClaudeBot&verified=no", []string{"fake"}},
		{"verified=unverifiable", []string{"meta"}}, // the MCP clients claim no bot
		{"bot=Meta-ExternalAgent&verified=unverifiable", []string{"meta"}},
		{"category=ai_crawler", []string{"real", "fake", "meta"}},
		{"category=unknown", []string{"list"}}, // the one without a category
		{"category=ai_agent", []string{"tool"}},
		{"status=4xx", []string{"fake", "meta"}},
		{"status=4XX", []string{"fake", "meta"}},
		{"status=404", []string{"meta"}},
		{"status=2xx&category=ai_crawler", []string{"real"}},
	} {
		q, _ := url.ParseQuery(tc.query)
		filter, err := eventFilter(q)
		if err != nil {
			t.Fatalf("%s: %v", tc.query, err)
		}
		var got []string
		for i := range all {
			if filter(&all[i]) {
				got = append(got, all[i].Request.ID)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.query, got, tc.want)
		}
	}

	none := event("none", "192.0.2.2", "/", 0, "allow", 200)
	if filter, _ := eventFilter(url.Values{"category": {"unknown"}}); !filter(&none) || filter(&real) {
		t.Error("category=unknown is the clients without one")
	}
	for _, bad := range []string{"status=6xx", "status=xx", "status=99", "status=abc", "status=4x", "verified=maybe"} {
		q, _ := url.ParseQuery(bad)
		if _, err := eventFilter(q); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

// A link to several decisions says what picked them.
func TestShareScopeLists(t *testing.T) {
	for query, want := range map[string]string{
		"bot=ClaudeBot&verified=no&action=block": "claiming to be ClaudeBot, not verified, refused",
		"mcp=docs%3A+tools%2Flist&status=4xx":    "MCP docs: tools/list, status 4xx",
		"ip=203.0.113.7&category=tool":           "from 203.0.113.x, category tool",
		// A network shows no more of its clients than a masked address.
		"ip=203.0.113.7/32":    "from 203.0.113.x",
		"ip=203.0.113.0/24":    "from 203.0.113.0/24",
		"ip=2001:db8:1:2::/64": "from 2001:db8:1::/48",
		"ip=2001:db8::/32":     "from 2001:db8::/32",
	} {
		q, _ := url.ParseQuery(query)
		if got := shareScope(q, "summary"); got != want {
			t.Errorf("%s: %q, want %q", query, got, want)
		}
	}
}

// ip takes a network as well as an address, and api and op pick an
// API's decisions, one of its operations, or what its document lacks.
func TestEventFilterNetworksAndAPIs(t *testing.T) {
	a := event("a", "2001:db8:1:2::7", "/api/x", 0, "allow", 200)
	a.Request.API.Name, a.Request.API.Operation = "shop", "GET /items/{id}"
	b := event("b", "2001:db8:1:2:ffff::1", "/api/y", 0, "allow", 200)
	b.Request.API.Name, b.Request.API.Unknown = "shop", "path"
	c := event("c", "2001:db8:1:3::1", "/", 0, "block", 403)
	d := event("d", "203.0.113.9", "/", 0, "block", 403)
	all := []events.Event{a, b, c, d}
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"ip=" + url.QueryEscape("2001:db8:1:2::/64"), []string{"a", "b"}},
		{"ip=" + url.QueryEscape("2001:db8:1::/48"), []string{"a", "b", "c"}},
		{"ip=" + url.QueryEscape("2001:db8:1:2::7"), []string{"a"}},
		{"ip=" + url.QueryEscape("2001:DB8:1:2:0::7"), []string{"a"}}, // the same address, written otherwise
		{"ip=" + url.QueryEscape("203.0.113.0/24"), []string{"d"}},
		{"ip=" + url.QueryEscape("203.0.113.77/24"), []string{"d"}}, // host bits set: the network
		{"api=shop", []string{"a", "b"}},
		{"api=shop&op=" + url.QueryEscape("GET /items/{id}"), []string{"a"}},
		{"api=shop&op=unknown", []string{"b"}},
		{"api=other", nil},
	} {
		q, _ := url.ParseQuery(tc.query)
		filter, err := eventFilter(q)
		if err != nil {
			t.Fatalf("%s: %v", tc.query, err)
		}
		var got []string
		for i := range all {
			if filter(&all[i]) {
				got = append(got, all[i].Request.ID)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.query, got, tc.want)
		}
	}
	for _, bad := range []string{"not-an-ip", "203.0.113.0/33", "2001:db8::/129"} {
		if _, err := eventFilter(url.Values{"ip": {bad}}); err == nil {
			t.Errorf("ip=%s accepted", bad)
		}
	}
}
