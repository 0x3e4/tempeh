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
	eps := []Endpoint{{Host: "mcp.example.com", Path: "/mcp"}, {Host: "*.tools.example.com", Path: "/"},
		{Host: "auth.example.com", Path: "/mcp", OAuthPaths: []string{"/.well-known/oauth-authorization-server", "/mcp/oauth"}},
		{Host: "dyn.example.com", Path: "/servers/*/mcp", OAuthPaths: []string{"/.well-known/oauth-protected-resource", "/servers/*/oauth"}}}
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
		// An authorization server below the endpoint's path.
		{"auth.example.com", "/mcp/oauth/register", 2, true},
		{"auth.example.com", "/mcp/oauthx", 2, false},
		{"auth.example.com", "/mcp", 2, false},
		// A * stands for one segment.
		{"dyn.example.com", "/servers/a1b2/mcp", 3, false},
		{"dyn.example.com", "/servers/a1b2/mcp/sse", 3, false},
		{"dyn.example.com", "/servers/mcp", -1, false},
		{"dyn.example.com", "/servers/a/b/mcp", -1, false},
		{"dyn.example.com", "/servers/a1b2/oauth/token", 3, true},
		{"dyn.example.com", "/.well-known/oauth-protected-resource/servers/a1b2/mcp", 3, true},
		// Below the endpoint as written, an OAuth path only once ";" is
		// dropped or "\" read as "/": routers serving /mcp/ take it for
		// the endpoint, so its checks apply.
		{"mcp.example.com", "/mcp/..;/.well-known/oauth-protected-resource", 0, false},
		{"mcp.example.com", `/mcp/x\..\..\.well-known\oauth-protected-resource`, 0, false},
		{"mcp.example.com", "/MCP/..;/.well-known/oauth-protected-resource", 0, false},
		{"auth.example.com", "/mcp/x/..;/oauth/token", 2, false},
		// Elsewhere such a spelling is still the OAuth path (Exact keeps
		// the browser checks on it).
		{"mcp.example.com", "/admin/..;/.well-known/oauth-protected-resource", 0, true},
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
		{Host: "a", Path: "/m", Auth: "basic"}, {Host: "a", Path: "/m", Clients: []string{"nope"}}, {Host: "a", Path: "/m", Origins: []string{"claude.ai"}},
		{Host: "a", Path: "/mcp*"}, {Host: "a", Path: "/m?"}, {Host: "a", Path: "/m", OAuthPaths: []string{"/oauth/x*"}}, {Host: "a", Path: "/m", OAuthPaths: []string{"oauth"}}} {
		if err := Prepare([]Endpoint{bad}); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestCheck(t *testing.T) {
	ep := Endpoint{Host: "mcp.example.com", Path: "/mcp", Origins: []string{"https://claude.ai"}, Rate: 10}
	ep.Tools.Deny = []string{"delete_*"}
	eps := []Endpoint{ep, {Host: "internal", Path: "/mcp", Auth: "upstream", Clients: []string{"10.0.0.0/8"}, Methods: []string{"initialize", "tools/*"}},
		{Host: "ula", Path: "/mcp", Auth: "upstream", Clients: []string{"fc00::/7"}},
		{Host: "tor", Path: "/mcp", Auth: "upstream", Clients: []string{"fc00:dead:beef:4dad::/96"}}}
	if err := Prepare(eps); err != nil {
		t.Fatal(err)
	}
	pub, internal, ula, tor := &eps[0], &eps[1], &eps[2], &eps[3]
	circuit := netip.MustParseAddr("fc00:dead:beef:4dad::1:6")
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
		{"discovery post", pub, func(r *Request) { r.Info.Kind, r.Path = "discovery", "/.well-known/oauth-authorization-server" }, "method", 405},
		{"token endpoint post", pub, func(r *Request) { r.Info.Kind, r.Path, r.Auth, r.Exact = "discovery", "/oauth/token", "", true }, "", 0},
		// Another spelling of an OAuth path may reach another handler: no
		// POST exemption for it.
		{"lenient token endpoint post", pub, func(r *Request) { r.Info.Kind, r.Path, r.Auth = "discovery", "/admin/..;/oauth/token", "" }, "method", 405},
		{"token endpoint put", pub, func(r *Request) { r.Method, r.Info.Kind, r.Path = "PUT", "discovery", "/oauth/token" }, "method", 405},
		{"put", pub, func(r *Request) { r.Method, r.Info.Kind = "PUT", "PUT" }, "method", 405},
		{"internal from outside", internal, func(r *Request) {}, "client", 403},
		{"internal", internal, func(r *Request) { r.Client, r.Auth = netip.MustParseAddr("10.1.2.3"), "" }, "", 0},
		{"internal method", internal, func(r *Request) {
			r.Client, r.Info.Methods = netip.MustParseAddr("10.1.2.3"), []string{"resources/read"}
		}, "method", 403},
		// A Tor circuit lies in fc00::/7 but is no container: only an entry
		// that names circuits lets it in.
		{"container network", ula, func(r *Request) { r.Client, r.Auth = netip.MustParseAddr("fd12::5"), "" }, "", 0},
		{"circuit in the container range", ula, func(r *Request) { r.Client, r.Auth = circuit, "" }, "client", 403},
		{"circuit listed as circuits", tor, func(r *Request) { r.Client, r.Auth = circuit, "" }, "", 0},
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
	if got := pub.ResourceMetadataURL("mcp.example.com", "/mcp"); got != "https://mcp.example.com/.well-known/oauth-protected-resource/mcp" {
		t.Errorf("resource metadata: %s", got)
	}
}

func TestResourceMetadataURLWithWildcard(t *testing.T) {
	eps := []Endpoint{{Host: "dyn.example.com", Path: "/servers/*/mcp"}, {Host: "mcp.example.com", Path: "/mcp"}}
	if err := Prepare(eps); err != nil {
		t.Fatal(err)
	}
	if got := eps[0].ResourceMetadataURL("dyn.example.com", "/servers/AbC9/mcp/sse"); got != "https://dyn.example.com/.well-known/oauth-protected-resource/servers/AbC9/mcp" {
		t.Errorf("wildcard: %s", got)
	}
	if got := eps[1].ResourceMetadataURL("MCP.example.com", "/MCP"); got != "https://mcp.example.com/.well-known/oauth-protected-resource/mcp" {
		t.Errorf("plain: %s", got)
	}
}
