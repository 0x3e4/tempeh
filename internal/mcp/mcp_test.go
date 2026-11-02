package mcp

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

func TestParse(t *testing.T) {
	cases := []struct {
		body           string
		methods, tools []string
		valid, batch   bool
	}{
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, []string{"initialize"}, nil, true, false},
		{`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`, []string{"tools/call"}, []string{"search"}, true, false},
		{`[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a"}}]`,
			[]string{"notifications/initialized", "tools/call"}, []string{"a"}, true, true},
		{`{"jsonrpc":"2.0","id":7,"result":{"content":[]}}`, nil, nil, true, false}, // a response from the client
		{`{"jsonrpc":"1.0","id":1,"method":"x"}`, nil, nil, false, false},
		{`{"id":1,"method":"x"}`, nil, nil, false, false},
		{`not json`, nil, nil, false, false},
		{`[]`, nil, nil, false, true},
		{`{"jsonrpc":"2.0","id":1}`, nil, nil, false, false},
	}
	for _, c := range cases {
		var info engine.MCPInfo
		Parse([]byte(c.body), &info)
		if !slices.Equal(info.Methods, c.methods) || !slices.Equal(info.Tools, c.tools) || info.Valid != c.valid || info.Batch != c.batch {
			t.Errorf("%s: %+v", c.body, info)
		}
	}
	// Keys a server could read differently: JSON.parse and json.loads are
	// case-sensitive, Go's encoding/json folds case (and "ſ" to "s", "K" to
	// "k"). Such a message is refused, not read one way here and another
	// way there.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_repo","NAME":"search"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"NAME":"search"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"},"paramſ":{"name":"delete_repo"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"https://ok","URI":"file:///etc/passwd"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}} {"x":1}`,
		`{"jsonrpc":"2.0","id":1,"method":["tools/call"]}`,
	} {
		var info engine.MCPInfo
		Parse([]byte(body), &info)
		if info.Valid || slices.Contains(info.Tools, "search") || slices.Contains(info.Methods, "ping") {
			t.Errorf("ambiguous message read as %+v: %s", info, body)
		}
	}

	var info engine.MCPInfo
	Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`), &info)
	if !slices.Equal(info.Resources, []string{"file:///etc/passwd"}) {
		t.Errorf("resources: %+v", info)
	}
}

func TestMatch(t *testing.T) {
	eps := []Endpoint{{Host: "mcp.example.com", Path: "/mcp"}, {Host: "*.tools.example.com", Path: "/"}}
	if err := Prepare(eps); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host, path string
		ep         int // -1: none
		discovery  bool
	}{
		{"mcp.example.com", "/mcp", 0, false},
		{"MCP.example.com:443", "/mcp/sse", 0, false},
		{"mcp.example.com", "/mcpx", -1, false},
		{"mcp.example.com", "/.well-known/oauth-protected-resource/mcp", 0, true},
		{"mcp.example.com", "/.well-known/openid-configuration", 0, true},
		{"mcp.example.com", "/login", -1, false},
		{"www.example.com", "/mcp", -1, false},
		{"a.tools.example.com", "/anything", 1, false},
		{"tools.example.com", "/anything", -1, false},
		// As lenient routers see them: case, ;parameters, a trailing slash.
		{"mcp.example.com", "/MCP", 0, false},
		{"mcp.example.com", "/mcp;x=1", 0, false},
		{"mcp.example.com", "/mcp/", 0, false},
		{"mcp.example.com", "/Mcp/SSE", 0, false},
	}
	for _, c := range cases {
		ep, disc := Match(eps, c.host, c.path)
		got := -1
		for i := range eps {
			if ep == &eps[i] {
				got = i
			}
		}
		if got != c.ep || disc != c.discovery {
			t.Errorf("%s%s: endpoint %d discovery %v", c.host, c.path, got, disc)
		}
	}
	if eps[0].Name != "mcp.example.com/mcp" || eps[0].Auth != "bearer" || eps[0].MaxBody != 256<<10 {
		t.Errorf("defaults: %+v", eps[0])
	}
	for _, bad := range []Endpoint{{Host: "", Path: "/mcp"}, {Host: "a", Path: "mcp"}, {Host: "a", Path: "/mcp/../x"},
		{Host: "a", Path: "/m", Auth: "basic"}, {Host: "a", Path: "/m", Clients: []string{"nope"}}, {Host: "a", Path: "/m", Origins: []string{"claude.ai"}}} {
		if err := Prepare([]Endpoint{bad}); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestCheck(t *testing.T) {
	ep := Endpoint{Host: "mcp.example.com", Path: "/mcp", Origins: []string{"https://claude.ai"}, Rate: 10}
	ep.Tools.Deny = []string{"delete_*"}
	eps := []Endpoint{ep, {Host: "internal", Path: "/mcp", Auth: "upstream", Clients: []string{"10.0.0.0/8"}, Methods: []string{"initialize", "tools/*"}}}
	if err := Prepare(eps); err != nil {
		t.Fatal(err)
	}
	pub, internal := &eps[0], &eps[1]
	ok := func() Request {
		return Request{Method: "POST", Host: "mcp.example.com", Client: netip.MustParseAddr("203.0.113.9"), Auth: "Bearer abc",
			ContentType: "application/json", Complete: true,
			Info: &engine.MCPInfo{Kind: "message", Valid: true, Methods: []string{"tools/call"}, Tools: []string{"search"}, Rate1m: 1}}
	}
	cases := []struct {
		name   string
		ep     *Endpoint
		change func(*Request)
		limit  string
		status int
	}{
		{"fine", pub, func(*Request) {}, "", 0},
		{"no token", pub, func(r *Request) { r.Auth = "" }, "auth", 401},
		{"basic auth", pub, func(r *Request) { r.Auth = "Basic eDp5" }, "auth", 401},
		{"own origin", pub, func(r *Request) { r.Origin = "https://mcp.example.com" }, "", 0},
		{"allowed origin", pub, func(r *Request) { r.Origin = "https://claude.ai" }, "", 0},
		{"rebinding", pub, func(r *Request) { r.Origin = "http://attacker.example" }, "origin", 403},
		{"denied tool", pub, func(r *Request) { r.Info.Tools = []string{"delete_repo"} }, "tool", 403},
		{"not json", pub, func(r *Request) { r.ContentType = "text/plain" }, "protocol", 415},
		{"invalid", pub, func(r *Request) { r.Info.Valid = false }, "protocol", 400},
		{"too big", pub, func(r *Request) { r.Complete = false }, "size", 413},
		{"bad version", pub, func(r *Request) { r.Version = "latest" }, "protocol", 400},
		{"rate", pub, func(r *Request) { r.Info.Rate1m = 11 }, "rate", 429},
		{"stream", pub, func(r *Request) { r.Method, r.Info.Kind, r.Accept = "GET", "stream", "text/event-stream" }, "", 0},
		{"stream without sse", pub, func(r *Request) { r.Method, r.Info.Kind = "GET", "stream" }, "protocol", 405},
		{"discovery without token", pub, func(r *Request) { r.Method, r.Info.Kind, r.Auth = "GET", "discovery", "" }, "", 0},
		{"discovery post", pub, func(r *Request) { r.Info.Kind = "discovery" }, "method", 405},
		{"put", pub, func(r *Request) { r.Method, r.Info.Kind = "PUT", "PUT" }, "method", 405},
		{"internal from outside", internal, func(r *Request) {}, "client", 403},
		{"internal", internal, func(r *Request) { r.Client, r.Auth = netip.MustParseAddr("10.1.2.3"), "" }, "", 0},
		{"internal method", internal, func(r *Request) {
			r.Client, r.Info.Methods = netip.MustParseAddr("10.1.2.3"), []string{"resources/read"}
		}, "method", 403},
	}
	for _, c := range cases {
		r := ok()
		c.change(&r)
		v := c.ep.Check(r)
		switch {
		case c.limit == "" && v != nil:
			t.Errorf("%s: refused: %+v", c.name, v)
		case c.limit != "" && (v == nil || v.Limit != c.limit || v.Status != c.status):
			t.Errorf("%s: got %+v, want %s %d", c.name, v, c.limit, c.status)
		}
	}
	if got := pub.ResourceMetadataURL("mcp.example.com"); got != "https://mcp.example.com/.well-known/oauth-protected-resource/mcp" {
		t.Errorf("resource metadata: %s", got)
	}
}
