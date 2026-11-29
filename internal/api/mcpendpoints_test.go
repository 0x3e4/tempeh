package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/onion"
	"github.com/0x3e4/tempeh/internal/privacy"
)

const mcpFile = `hosts: [mcp.example.com, ops.example.com, "*.tools.example.com"]
mcp:
  endpoints:
    # the public one
    - name: docs
      host: mcp.example.com
      path: /mcp
      rate: 120   # per session
    # internal, without a name of its own
    - host: ops.example.com
      path: /mcp
      auth: upstream
`

func mcpReport(t *testing.T, c actionClient) MCPEndpointsReport {
	t.Helper()
	var rep MCPEndpointsReport
	code, b := c.do("GET", "/api/mcp/endpoints", "", nil)
	if code != 200 {
		t.Fatalf("list: %d %s", code, b)
	}
	if err := json.Unmarshal([]byte(b), &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

func mcpBody(t *testing.T, d MCPEndpointDoc, version string) string {
	t.Helper()
	b, err := json.Marshal(MCPEndpointRequest{Endpoint: d, Version: version})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The endpoints in effect, and the file's with their version; a new one is
// added in shadow at the end, a change is made where the endpoint stands
// and leaves the others and their comments alone, and one goes out.
func TestMCPEndpoints(t *testing.T) {
	e := setupWith(t, mcpFile)
	path := withConfigFile(t, e)
	withAudit(t, e)
	c := dashboardActions(t, e)

	rep := mcpReport(t, c)
	if len(rep.Endpoints) != 2 || rep.Endpoints[0].Name != "docs" || rep.Endpoints[1].Name != "ops.example.com/mcp" ||
		rep.Endpoints[0].Mode != "enforce" || rep.Endpoints[1].Auth != "upstream" || rep.Endpoints[0].MaxBody != 256<<10 {
		t.Fatalf("in effect: %+v", rep.Endpoints)
	}
	if rep.File == nil || rep.File.Pending || len(rep.File.Endpoints) != 2 || rep.File.Endpoints[1].Name != "" ||
		rep.File.Endpoints[0].MaxBody != "" || rep.File.Endpoints[0].OAuthPaths != nil {
		t.Fatalf("the file's, without defaults: %+v", rep.File)
	}
	if !rep.Config.Writes || rep.Server.Enabled {
		t.Errorf("config %+v, server %+v", rep.Config, rep.Server)
	}

	// Added: in shadow, whatever it asked, at the end.
	add := MCPEndpointDoc{Name: "files", Host: "A.Tools.Example.com", Path: "/rpc", Mode: "enforce",
		Origins: []string{"https://Claude.ai/"}, Clients: []string{"10.0.0.0/8", "192.0.2.7"},
		Tools: &MCPToolsDoc{Deny: []string{"delete_*"}}}
	if code, b := c.do("POST", "/api/mcp/endpoints", mcpBody(t, add, ""), nil); code != 200 {
		t.Fatalf("add: %d %s", code, b)
	}
	fileHas(t, path, "      auth: upstream\n    - name: files\n      host: a.tools.example.com\n      path: /rpc\n      mode: shadow\n"+
		"      clients:\n        - 10.0.0.0/8\n        - 192.0.2.7\n      origins:\n        - https://claude.ai\n      tools:\n        deny:\n          - delete_*\n")
	rep = mcpReport(t, c)
	if len(rep.Endpoints) != 3 || rep.Endpoints[2].Name != "files" || rep.Endpoints[2].Mode != "shadow" {
		t.Fatalf("after the add: %+v", rep.Endpoints)
	}
	if code, _ := c.do("POST", "/api/mcp/endpoints", mcpBody(t, add, ""), nil); code != http.StatusBadRequest {
		t.Errorf("a second endpoint named files: %d", code)
	}

	// Changed where it stands: the comment above it stays, those after it
	// too; a stale version is refused.
	d := rep.File.Endpoints[0]
	d.Mode, d.Rate = "shadow", 60
	if code, b := c.do("PUT", "/api/mcp/endpoints/docs", mcpBody(t, d, rep.File.Version), nil); code != 200 {
		t.Fatalf("change: %d %s", code, b)
	}
	fileHas(t, path, "  endpoints:\n    # the public one\n    - name: docs\n      host: mcp.example.com\n      path: /mcp\n      mode: shadow\n      rate: 60\n"+
		"    # internal, without a name of its own\n    - host: ops.example.com\n")
	if e.a.Config().MCP.Endpoints[0].Mode != "shadow" {
		t.Error("the change is not in effect")
	}
	d.Rate = 30
	if code, _ := c.do("PUT", "/api/mcp/endpoints/docs", mcpBody(t, d, rep.File.Version), nil); code != http.StatusConflict {
		t.Errorf("a change on a stale version: %d", code)
	}

	// One without a name is found by its host and path, and stays without.
	rep = mcpReport(t, c)
	ops := rep.File.Endpoints[1]
	ops.Name = "ops.example.com/mcp"
	ops.Methods = []string{"initialize", "tools/*"}
	if code, b := c.do("PUT", "/api/mcp/endpoints/"+url.PathEscape("ops.example.com/mcp"), mcpBody(t, ops, rep.File.Version), nil); code != 200 {
		t.Fatalf("change the unnamed one: %d %s", code, b)
	}
	fileHas(t, path, "    - host: ops.example.com\n      path: /mcp\n      auth: upstream\n      methods:\n        - initialize\n        - tools/*\n")

	// Out.
	rep = mcpReport(t, c)
	if code, _ := c.do("DELETE", "/api/mcp/endpoints/files?version=stale", "", nil); code != http.StatusConflict {
		t.Errorf("a remove on a stale version: %d", code)
	}
	if code, _ := c.do("DELETE", "/api/mcp/endpoints/nope?version="+rep.File.Version, "", nil); code != http.StatusNotFound {
		t.Errorf("no such endpoint: %d", code)
	}
	if code, b := c.do("DELETE", "/api/mcp/endpoints/files?version="+rep.File.Version, "", nil); code != 200 {
		t.Fatalf("remove: %d %s", code, b)
	}
	fileLacks(t, path, "files")
	if len(e.a.Config().MCP.Endpoints) != 2 {
		t.Errorf("in effect: %+v", e.a.Config().MCP.Endpoints)
	}
}

// The first endpoint of a file without mcp: makes the section.
func TestMCPEndpointFirst(t *testing.T) {
	e := setupWith(t, "hosts: [mcp.example.com]\n")
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	if rep := mcpReport(t, c); len(rep.Endpoints) != 0 || rep.File == nil || rep.File.Version != "absent" || rep.File.Pending {
		t.Fatalf("none yet: %+v", rep)
	}
	if code, b := c.do("POST", "/api/mcp/endpoints", mcpBody(t, MCPEndpointDoc{Host: "mcp.example.com", Path: "/mcp"}, ""), nil); code != 200 {
		t.Fatalf("add: %d %s", code, b)
	}
	fileHas(t, path, "\nmcp:\n  endpoints:\n    - host: mcp.example.com\n      path: /mcp\n      mode: shadow\n")
	if eps := e.a.Config().MCP.Endpoints; len(eps) != 1 || eps[0].Name != "mcp.example.com/mcp" || !eps[0].Shadow() {
		t.Errorf("in effect: %+v", eps)
	}
}

// What a page must not write: a whole host, a host tempeh does not serve,
// and what tempeh would not load.
func TestMCPEndpointRefused(t *testing.T) {
	e := setupWith(t, mcpFile)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	before, _ := os.ReadFile(path)
	ok := MCPEndpointDoc{Host: "mcp.example.com", Path: "/v2"}
	for name, edit := range map[string]func(d *MCPEndpointDoc){
		"a whole host":        func(d *MCPEndpointDoc) { d.Path = "/" },
		"every path":          func(d *MCPEndpointDoc) { d.Path = "/*" },
		"every path below":    func(d *MCPEndpointDoc) { d.Path = "/*/*" },
		"a host not served":   func(d *MCPEndpointDoc) { d.Host = "other.example.org" },
		"a wider wildcard":    func(d *MCPEndpointDoc) { d.Host = "*.example.com" },
		"an address host":     func(d *MCPEndpointDoc) { d.Host = "[2001:db8::1]" },
		"an unclean path":     func(d *MCPEndpointDoc) { d.Path = "/a/../mcp" },
		"a path with ;":       func(d *MCPEndpointDoc) { d.Path = "/mcp;x" },
		"half a segment":      func(d *MCPEndpointDoc) { d.Path = "/srv*/mcp" },
		"an origin with path": func(d *MCPEndpointDoc) { d.Origins = []string{"https://claude.ai/x"} },
		"no origin":           func(d *MCPEndpointDoc) { d.Origins = []string{"claude.ai"} },
		"a client":            func(d *MCPEndpointDoc) { d.Clients = []string{"intranet"} },
		"a bad glob":          func(d *MCPEndpointDoc) { d.Methods = []string{"tools/["} },
		"a glob with space":   func(d *MCPEndpointDoc) { d.Tools = &MCPToolsDoc{Allow: []string{"a b"}} },
		"a mode":              func(d *MCPEndpointDoc) { d.Mode = "off" },
		"an auth":             func(d *MCPEndpointDoc) { d.Auth = "none" },
		"a name":              func(d *MCPEndpointDoc) { d.Name = "docs: tools/call" },
		"a taken name":        func(d *MCPEndpointDoc) { d.Name = "docs" },
		"a taken default":     func(d *MCPEndpointDoc) { d.Host, d.Path = "ops.example.com", "/mcp" },
		"a rate":              func(d *MCPEndpointDoc) { d.Rate = -1 },
		"a size":              func(d *MCPEndpointDoc) { d.MaxBody = "1G" },
		"metadata over http":  func(d *MCPEndpointDoc) { d.ResourceMetadata = "http://mcp.example.com/m" },
		"an oauth path":       func(d *MCPEndpointDoc) { d.OAuthPaths = &[]string{"token"} },
	} {
		d := ok
		edit(&d)
		if code, b := c.do("POST", "/api/mcp/endpoints", mcpBody(t, d, ""), nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	if code, _ := c.do("POST", "/api/mcp/endpoints", `{"endpoint":{"host":"mcp.example.com","path":"/v2","shell":"x"}}`, nil); code != http.StatusBadRequest {
		t.Errorf("an unknown key: %d", code)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatalf("the file changed:\n%s", after)
	}

	// A change without the version it was made on.
	if code, _ := c.do("PUT", "/api/mcp/endpoints/docs", mcpBody(t, MCPEndpointDoc{Name: "docs", Host: "mcp.example.com", Path: "/mcp"}, ""), nil); code != http.StatusBadRequest {
		t.Errorf("a change without a version: %d", code)
	}

	// Two endpoints of the same name in the file: which one is not clear.
	os.WriteFile(path, []byte(strings.Replace(mcpFile, "    - host: ops.example.com\n", "    - name: docs\n      host: ops.example.com\n", 1)), 0o640)
	rep := mcpReport(t, c)
	if code, b := c.do("PUT", "/api/mcp/endpoints/docs", mcpBody(t, MCPEndpointDoc{Name: "docs", Host: "mcp.example.com", Path: "/mcp"}, rep.File.Version), nil); code != http.StatusConflict ||
		!strings.Contains(b, "more than one") {
		t.Errorf("two named docs: %d %s", code, b)
	}
	if !rep.File.Pending {
		t.Error("a file changed by hand is not pending")
	}

	// One written by hand, not loaded yet: an add of its name says so.
	os.WriteFile(path, []byte(mcpFile+"    - name: late\n      host: mcp.example.com\n      path: /late\n"), 0o640)
	if code, b := c.do("POST", "/api/mcp/endpoints", mcpBody(t, MCPEndpointDoc{Name: "late", Host: "mcp.example.com", Path: "/v3"}, ""), nil); code != http.StatusConflict ||
		!strings.Contains(b, "not in effect yet") {
		t.Errorf("a name the file has, not loaded: %d %s", code, b)
	}
}

// Endpoints are settings of tempeh.yaml only: without a file tempeh
// writes, they are shown and not changed. Viewers see them; only admins
// change them.
func TestMCPEndpointsReadOnly(t *testing.T) {
	e := setupWith(t, mcpFile)
	withConfigFile(t, e)
	var rep MCPEndpointsReport
	if code := e.call("GET", "/v1/mcp/endpoints", "reader", nil, &rep); code != 200 || len(rep.Endpoints) != 2 {
		t.Fatalf("a viewer: %d %+v", code, rep)
	}
	body := []byte(mcpBody(t, MCPEndpointDoc{Host: "mcp.example.com", Path: "/v2"}, ""))
	if code := e.call("POST", "/v1/mcp/endpoints", "reader", body, nil); code != http.StatusForbidden {
		t.Errorf("a viewer adds: %d", code)
	}
	e.a.Config().WriteConfig = "off"
	c := dashboardActions(t, e)
	if code, b := c.do("POST", "/api/mcp/endpoints", mcpBody(t, MCPEndpointDoc{Host: "mcp.example.com", Path: "/v2"}, ""), nil); code != http.StatusConflict ||
		!strings.Contains(b, "write_config is off") {
		t.Errorf("write_config off: %d %s", code, b)
	}
	if rep := mcpReport(t, c); rep.Config.Writes || len(rep.Endpoints) != 2 {
		t.Errorf("read-only: %+v", rep)
	}
}

const mcpAllowFile = `hosts: [mcp.example.com]
mcp:
  endpoints:
    # with every list
    - name: docs
      host: mcp.example.com
      path: /mcp
      tools: {allow: [search, "read_*"], deny: [drop, "delete_*"]}
      methods: [initialize, "tools/*"]
      origins: ["https://claude.ai"]
      clients: [10.0.0.0/8]
    - name: open
      host: mcp.example.com
      path: /open
`

// What an endpoint refused is allowed with one click, as little as that
// takes; never by widening a pattern, never a name that is a glob, and
// never what it allows already.
func TestMCPAllow(t *testing.T) {
	e := setupWith(t, mcpAllowFile)
	path := withConfigFile(t, e)
	withAudit(t, e)
	c := dashboardActions(t, e)
	allow := func(endpoint, kind, value string) (int, string) {
		t.Helper()
		rep := mcpReport(t, c)
		b, _ := json.Marshal(MCPAllowRequest{Endpoint: endpoint, Kind: kind, Value: value, Version: rep.File.Version})
		return c.do("POST", "/api/mcp/allow", string(b), nil)
	}
	docs := func() MCPEndpointDoc {
		t.Helper()
		return mcpReport(t, c).File.Endpoints[0]
	}

	for _, tc := range []struct {
		endpoint, kind, value string
		code                  int
		says                  string
	}{
		{"docs", "tool", "write", 200, ""},
		{"docs", "tool", "drop", 200, ""},                    // off the deny list, onto the allow list
		{"docs", "tool", "delete_all", 409, `by \"delete_*`}, // a pattern is not widened
		{"docs", "tool", "read_mail", 409, "already"},
		{"docs", "tool", "*", 400, "as it is"},
		{"docs", "tool", "a[b]", 400, "as it is"},
		{"docs", "method", "resources/read", 200, ""},
		{"docs", "method", "tools/call", 409, "already"},
		{"docs", "method", "resources/*", 400, "as it is"},
		{"docs", "origin", "https://Chat.Example.org/", 200, ""},
		{"docs", "origin", "https://chat.example.org", 409, "already"},
		{"docs", "origin", "javascript:alert(1)", 400, "origin"},
		{"docs", "origin", "https://x.example/path", 400, "origin"},
		{"docs", "client", "192.0.2.7", 200, ""},
		{"docs", "client", "10.1.2.3", 409, "already"},
		{"docs", "client", "::ffff:192.0.2.7", 409, "already"},
		{"docs", "client", "intranet", 400, "invalid ip"},
		{"docs", "client", onion.Circuits.Addr().Next().String(), 400, "onion"},
		{"open", "client", "192.0.2.8", 409, "anyone"},
		{"open", "tool", "x", 409, "already"},
		{"docs", "rate", "1", 400, "kind"},
		{"nope", "tool", "x", 404, ""},
	} {
		code, b := allow(tc.endpoint, tc.kind, tc.value)
		if code != tc.code || !strings.Contains(b, tc.says) {
			t.Errorf("%s %s %q: %d %s", tc.endpoint, tc.kind, tc.value, code, b)
		}
	}

	d := docs()
	if !slices.Equal(d.Tools.Allow, []string{"search", "read_*", "write", "drop"}) || !slices.Equal(d.Tools.Deny, []string{"delete_*"}) ||
		!slices.Equal(d.Methods, []string{"initialize", "tools/*", "resources/read"}) ||
		!slices.Equal(d.Origins, []string{"https://claude.ai", "https://chat.example.org"}) ||
		!slices.Equal(d.Clients, []string{"10.0.0.0/8", "192.0.2.7"}) {
		t.Errorf("the endpoint now: %+v %+v", d, d.Tools)
	}
	// Still where it was, with its comment; the next one untouched.
	fileHas(t, path, "  endpoints:\n    # with every list\n    - name: docs\n")
	fileHas(t, path, "    - name: open\n      host: mcp.example.com\n      path: /open\n")
	if ep := e.a.Config().MCP.Endpoints[0]; !slices.Contains(ep.Tools.Allow, "drop") || slices.Contains(ep.Tools.Deny, "drop") {
		t.Errorf("not in effect: %+v", ep.Tools)
	}

	// Made on a stale version, nothing changes.
	b, _ := json.Marshal(MCPAllowRequest{Endpoint: "docs", Kind: "tool", Value: "other", Version: "stale"})
	if code, _ := c.do("POST", "/api/mcp/allow", string(b), nil); code != http.StatusConflict {
		t.Errorf("a stale allow: %d", code)
	}
	// A viewer allows nothing.
	if code := e.call("POST", "/v1/mcp/allow", "reader", b, nil); code != http.StatusForbidden {
		t.Errorf("a viewer allows: %d", code)
	}
}

// With pseudonyms, decisions name a client by one: allowing it writes the
// address it stands for, and the audit log keeps the pseudonym.
func TestMCPAllowPseudonym(t *testing.T) {
	e := setupWith(t, mcpAllowFile)
	path := withConfigFile(t, e)
	withAudit(t, e)
	c := dashboardActions(t, e)
	e.a.Edge.Privacy, _ = privacy.New(nil)
	name := e.a.Edge.Privacy.Of("198.51.100.4")
	if !privacy.IsPseudonym(name) {
		t.Fatalf("no pseudonym: %q", name)
	}
	rep := mcpReport(t, c)
	b, _ := json.Marshal(MCPAllowRequest{Endpoint: "docs", Kind: "client", Value: name, Version: rep.File.Version})
	if code, body := c.do("POST", "/api/mcp/allow", string(b), nil); code != 200 {
		t.Fatalf("allow a pseudonym: %d %s", code, body)
	}
	fileHas(t, path, "        - 198.51.100.4\n")
	var page audit.Page
	e.call("GET", "/v1/audit?kind=change", "admin", nil, &page)
	for _, en := range page.Entries {
		if en.Fields["allow"] == "client" && en.Fields["value"] != name {
			t.Errorf("the audit log names %v, not the pseudonym", en.Fields["value"])
		}
	}
	unknown := "ip-000000000000"
	b, _ = json.Marshal(MCPAllowRequest{Endpoint: "docs", Kind: "client", Value: unknown, Version: mcpReport(t, c).File.Version})
	if code, _ := c.do("POST", "/api/mcp/allow", string(b), nil); code != http.StatusBadRequest {
		t.Errorf("an unknown pseudonym: %d", code)
	}
}
