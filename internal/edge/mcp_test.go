package edge

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// mcpHarness serves an MCP endpoint at 127.0.0.1/mcp, with a rule that
// challenges every request: browsers' rules must not reach MCP clients.
func mcpHarness(t *testing.T, endpoint string) *harness {
	t.Helper()
	dir := t.TempDir()
	rule := "rules:\n  - id: challenge-all\n    when: req.path_normalized.startsWith(\"/\")\n    action: challenge\n"
	if err := os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	return newHarness(t, "policies: [../../policies, "+dir+"]\nmcp:\n  endpoints:\n    - "+endpoint+"\n")
}

// sdk is how an MCP SDK client looks: a script, no Accept-Language.
var sdk = map[string]string{"User-Agent": "python-httpx/0.28.1", "Accept": "application/json, text/event-stream",
	"Content-Type": "application/json", "Authorization": "Bearer t0ken", "Mcp-Session-Id": "s3cret-session"}

func (h *harness) mcp(path, body string, hdr map[string]string, drop ...string) (*http.Response, events.Event) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.front.URL+path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, k := range drop {
		req.Header.Del(k)
	}
	return h.do(h.front.Client(), req)
}

func rules(ev events.Event) string {
	var ids []string
	for _, m := range ev.Decision.Matches {
		ids = append(ids, m.Rule)
	}
	return strings.Join(ids, " ")
}

func TestMCPEndpoint(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp, origins: ["https://claude.ai"], rate: 5, tools: {deny: ["delete_*"]}}`)
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search","arguments":{"q":"tempeh"}}}`

	// Without a token: 401 and where to find the OAuth metadata, no penalty.
	resp, ev := h.mcp("/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, sdk, "Authorization", "Mcp-Session-Id")
	want := `Bearer resource_metadata="https://` + strings.TrimPrefix(h.front.URL, "http://") + `/.well-known/oauth-protected-resource/mcp"`
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != want || h.hits.Load() != 0 {
		t.Fatalf("no token: %d %v %+v", resp.StatusCode, resp.Header, ev.Decision)
	}
	if ev.Request.MCP.Kind != "message" || ev.Request.MCP.Methods[0] != "initialize" || ev.Request.Client.Penalty != 0 {
		t.Fatalf("no token event: %+v", ev.Request.MCP)
	}

	// The OAuth metadata: no token needed, no browser rules, no challenge.
	resp, ev = h.get("/.well-known/oauth-protected-resource/mcp", map[string]string{"User-Agent": "python-httpx/0.28.1"})
	if resp.StatusCode != http.StatusOK || ev.Request.MCP.Kind != "discovery" || strings.Contains(rules(ev), "scripted-client") ||
		!strings.Contains(rules(ev), "mcp.no_challenge") {
		t.Fatalf("discovery: %d %+v", resp.StatusCode, ev.Decision)
	}

	// A tool call goes through, whole, and is recorded; the session id is not.
	resp, ev = h.mcp("/mcp", call, sdk)
	if resp.StatusCode != http.StatusOK || string(h.body()) != call || ev.Decision.Action != engine.ActionAllow {
		t.Fatalf("tool call: %d %q %+v", resp.StatusCode, h.body(), ev.Decision)
	}
	if m := ev.Request.MCP; m.Tools[0] != "search" || !m.Valid || !m.Session || m.Endpoint != "127.0.0.1/mcp" {
		t.Fatalf("tool call event: %+v", m)
	}
	if v := ev.Request.Headers["mcp-session-id"]; v == "s3cret-session" {
		t.Fatal("the session id was recorded")
	}
	if h.lastHdr.Get("Mcp-Session-Id") != "s3cret-session" {
		t.Fatal("the upstream did not get the session id")
	}

	refused := func(name, path, body string, hdr map[string]string, status int, rule string) {
		t.Helper()
		before := h.hits.Load()
		resp, ev := h.mcp(path, body, hdr)
		if resp.StatusCode != status || !strings.Contains(rules(ev), rule) || h.hits.Load() != before {
			t.Errorf("%s: %d %s %+v", name, resp.StatusCode, rules(ev), ev.Decision)
		}
	}
	refused("denied tool", "/mcp", strings.Replace(call, "search", "delete_repo", 1), sdk, 403, "mcp.tool")
	refused("not JSON-RPC", "/mcp", `{"hello":"world"}`, sdk, 400, "mcp.protocol")
	evil := map[string]string{}
	for k, v := range sdk {
		evil[k] = v
	}
	evil["Origin"] = "http://rebind.example"
	refused("foreign origin", "/mcp", call, evil, 403, "mcp.origin")
	evil["Origin"] = "https://claude.ai"
	if resp, _ := h.mcp("/mcp", call, evil); resp.StatusCode != http.StatusOK {
		t.Errorf("allowed origin: %d", resp.StatusCode)
	}

	// The session has sent 5 messages; the 6th is over the rate.
	refused("rate", "/mcp", call, sdk, 429, "mcp.rate")

	// Outside the endpoint, the browser rules and the challenge apply.
	resp, ev = h.mcp("/api", call, sdk)
	if resp.StatusCode != http.StatusForbidden || ev.Decision.Action != engine.ActionChallenge || ev.Request.MCP.Endpoint != "" {
		t.Fatalf("outside: %d %+v", resp.StatusCode, ev.Decision)
	}
}

func TestMCPShadowAndClients(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp, mode: shadow, tools: {allow: [search]}}`)
	resp, ev := h.mcp("/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell"}}`, sdk)
	if resp.StatusCode != http.StatusOK || ev.Decision.ShadowAction != engine.ActionBlock || !strings.Contains(rules(ev), "mcp.tool") {
		t.Fatalf("shadow: %d %+v", resp.StatusCode, ev.Decision)
	}

	h = mcpHarness(t, `{host: 127.0.0.1, path: /mcp, auth: upstream, clients: [10.0.0.0/8]}`)
	resp, ev = h.mcp("/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, sdk, "Authorization")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(rules(ev), "mcp.client") {
		t.Fatalf("clients: %d %+v", resp.StatusCode, ev.Decision)
	}
}
