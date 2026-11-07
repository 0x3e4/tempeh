package edge

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp, origins: ["https://claude.ai"], rate: 4, tools: {deny: ["delete_*"]}}`)
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search","arguments":{"q":"tempeh"}}}`

	// Without a token: 401 and where to find the OAuth metadata, no penalty.
	resp, ev := h.mcp("/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, sdk, "Authorization", "Mcp-Session-Id")
	want := `Bearer resource_metadata="https://` + strings.TrimPrefix(h.front.URL, "http://") + `/.well-known/oauth-protected-resource/mcp"`
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != want || h.hits.Load() != 0 {
		t.Fatalf("no token: %d %v %+v", resp.StatusCode, resp.Header, ev.Decision)
	}
	// Refused on its headers: the body was never read, and costs no reputation.
	if ev.Request.MCP.Kind != "message" || len(ev.Request.MCP.Methods) != 0 || ev.Request.Body.Type != "" || ev.Request.Client.Penalty != 0 {
		t.Fatalf("no token event: %+v %+v", ev.Request.MCP, ev.Request.Body)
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

	// The session has sent 4 messages (the one refused for its Origin was
	// never read); the 5th is over the rate.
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

// A message the server could read differently (here: a tool name in two
// cases) is refused before it reaches the server.
func TestMCPAmbiguousMessage(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp, tools: {deny: ["delete_*"]}}`)
	resp, ev := h.mcp("/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_repo","NAME":"search"}}`, sdk)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(rules(ev), "mcp.protocol") || h.hits.Load() != 0 {
		t.Fatalf("ambiguous: %d %s %+v", resp.StatusCode, rules(ev), ev.Request.MCP)
	}
}

// A request the endpoint refuses on its headers alone (no token here) is
// answered before its body is read: an attacker can't make tempeh buffer
// max_body per request without a token.
func TestMCPRefusesBeforeReadingTheBody(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp}`)
	conn, err := net.Dial("tcp", strings.TrimPrefix(h.front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A megabyte announced, a few bytes sent, and then nothing.
	fmt.Fprint(conn, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: python-httpx/0.28.1\r\n"+
		"Content-Type: application/json\r\nContent-Length: 1000000\r\n\r\n"+`{"jsonrpc":"2.0",`)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer before the body ended: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("got %d", resp.StatusCode)
	}
	ev := h.srv.Events.Recent(1, nil)[0]
	if ev.Request.Body.Type != "" || !strings.Contains(rules(ev), "mcp.auth") {
		t.Fatalf("body was read, or wrong refusal: %+v %s", ev.Request.Body, rules(ev))
	}
}

// Messages being read share one memory budget: with it used up (here by
// pretending), a message gets 503 instead of more memory, token or not.
func TestMCPBufferBudget(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp}`)
	h.srv.mcpBuffered.Store(mcpBufferBudget)
	resp, ev := h.mcp("/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, sdk)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" ||
		!strings.Contains(rules(ev), "mcp.busy") || ev.Request.Body.Type != "" || h.hits.Load() != 0 {
		t.Fatalf("over budget: %d %s %+v", resp.StatusCode, rules(ev), ev.Request.Body)
	}
	h.srv.mcpBuffered.Store(0)
	if resp, _ := h.mcp("/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, sdk); resp.StatusCode != http.StatusOK {
		t.Fatalf("within budget: %d", resp.StatusCode)
	}
	if got := h.srv.mcpBuffered.Load(); got != 0 {
		t.Fatalf("budget not given back: %d", got)
	}
}

// Regression: one client can't hold the whole budget. A message holds what
// it is, not max_body, while the upstream answers; a client over its share
// gets 429 for itself, and the others still get through.
func TestMCPBudgetPerClient(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /slow}`)
	msg := `{"jsonrpc":"2.0","id":1,"method":"initialize"}`
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, _ := h.mcp("/slow", msg, sdk)
		resp.Body.Close()
	}()
	deadline := time.Now().Add(5 * time.Second)
	for h.srv.mcpBuffered.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := h.srv.mcpBuffered.Load(); got != int64(len(msg)) {
		t.Errorf("a %d-byte message holds %d bytes while the upstream answers", len(msg), got)
	}
	close(h.hold)
	<-done
	if got := h.srv.mcpBuffered.Load(); got != 0 {
		t.Fatalf("budget not given back: %d", got)
	}

	// This client already holds its share: 429 for it, not 503 for all.
	h.srv.mcpHeld.add("127.0.0.1", mcpClientShare)
	resp, ev := h.mcp("/slow", msg, sdk)
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(rules(ev), "mcp.busy") {
		t.Errorf("over the client's share: %d %s", resp.StatusCode, rules(ev))
	}
	// Another client holding its share leaves this one alone.
	h.srv.mcpHeld.add("127.0.0.1", -mcpClientShare)
	h.srv.mcpHeld.add("203.0.113.9", mcpClientShare)
	if resp, ev := h.mcp("/slow", msg, sdk); resp.StatusCode != http.StatusOK {
		t.Errorf("another client's share: %d %s", resp.StatusCode, rules(ev))
	}
}

// The rate counts per session only for sessions the server started: a
// client inventing a new Mcp-Session-Id for every message is counted by
// its address instead.
func TestMCPRateInventedSessions(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp, rate: 2}`)
	hdr := func(session string) map[string]string {
		m := map[string]string{}
		for k, v := range sdk {
			m[k] = v
		}
		m["Mcp-Session-Id"] = session
		return m
	}
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	// initialize: no session yet; the server answers with srv-session-1.
	if resp, _ := h.mcp("/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, sdk, "Mcp-Session-Id"); resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize: %d", resp.StatusCode)
	}
	h.mcp("/mcp", call, hdr("made-up-1")) // the address's 2nd message
	if resp, ev := h.mcp("/mcp", call, hdr("made-up-2")); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("invented sessions not counted together: %d %s", resp.StatusCode, rules(ev))
	}
	// The real session has its own count.
	if resp, ev := h.mcp("/mcp", call, hdr("srv-session-1")); resp.StatusCode != http.StatusOK || ev.Request.MCP.Rate1m != 1 {
		t.Fatalf("server's session: %d %+v", resp.StatusCode, ev.Request.MCP)
	}
}

// An authorization server on the endpoint's host: its token endpoint takes
// form POSTs, without a token; the metadata documents stay GET only.
func TestMCPOAuthEndpointsTakePosts(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp, oauth_paths: [/.well-known/oauth-authorization-server, /oauth/token]}`)
	post := func(path string) (int, events.Event) {
		req, _ := http.NewRequest("POST", h.front.URL+path, strings.NewReader("grant_type=authorization_code&code=x"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", "python-httpx/0.28.1")
		resp, err := h.front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, h.srv.Events.Recent(1, nil)[0]
	}
	if code, ev := post("/oauth/token"); code != http.StatusOK || ev.Request.MCP.Kind != "discovery" || ev.Decision.Action != engine.ActionAllow {
		t.Fatalf("token endpoint: %d %+v", code, ev.Decision)
	}
	if code, ev := post("/.well-known/oauth-authorization-server"); code != http.StatusMethodNotAllowed {
		t.Fatalf("metadata posted: %d %+v", code, ev.Decision)
	}
}

// An authorization server below the endpoint's path (/mcp/oauth): its
// registration takes JSON that is no JSON-RPC message.
func TestMCPOAuthBelowTheEndpoint(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp, oauth_paths: [/.well-known/oauth-authorization-server, /mcp/oauth]}`)
	req, _ := http.NewRequest("POST", h.front.URL+"/mcp/oauth/register", strings.NewReader(`{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"client_name":"Claude"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "python-httpx/0.28.1")
	resp, err := h.front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	ev := h.srv.Events.Recent(1, nil)[0]
	if resp.StatusCode != http.StatusOK || ev.Request.MCP.Kind != "discovery" || ev.Decision.Action != engine.ActionAllow {
		t.Fatalf("registration: %d %s %+v", resp.StatusCode, ev.Request.MCP.Kind, ev.Decision)
	}
	// The endpoint itself still wants JSON-RPC and a token.
	if resp, ev := h.mcp("/mcp", `{"client_name":"x"}`, sdk); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("endpoint: %d %+v", resp.StatusCode, ev.Decision)
	}
}

// A spelling of the endpoint that only some routers take for it (Tomcat's
// "..;", case, "\") gets the endpoint's checks, but not its exemption from
// the challenge: other routers take it for another path entirely.
func TestMCPLenientSpellingKeepsTheChallenge(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp}`)
	ua := map[string]string{"User-Agent": "python-httpx/0.28.1"}
	for _, p := range []string{
		"/admin/..;/.well-known/oauth-protected-resource",
		"/admin/..;/mcp",
		"/MCP",
		"/x;a=b/../mcp",
	} {
		before := h.hits.Load()
		resp, ev := h.get(p, ua)
		if ev.Request.MCP.Endpoint == "" {
			t.Errorf("%s: not taken for the endpoint, its checks would not apply", p)
		}
		// Challenged, or refused by the endpoint's own checks: never let through.
		if ev.Decision.Action == engine.ActionAllow || strings.Contains(rules(ev), "mcp.no_challenge") || h.hits.Load() != before {
			t.Errorf("%s: %d %s %+v", p, resp.StatusCode, rules(ev), ev.Decision)
		}
	}
	// As written, it still is spared the challenge.
	if _, ev := h.get("/.well-known/oauth-protected-resource/mcp", ua); !strings.Contains(rules(ev), "mcp.no_challenge") {
		t.Errorf("exact discovery: %+v", ev.Decision)
	}
}

// A path below the endpoint that becomes an OAuth path only once ";" is
// dropped or "\" read as "/" is not discovery: a router serving /mcp/ hands
// it to the MCP server, so it gets the endpoint's checks, token and tool
// list included.
func TestMCPOAuthSpellingBelowEndpoint(t *testing.T) {
	h := mcpHarness(t, `{host: 127.0.0.1, path: /mcp, tools: {deny: ["delete_*"]}}`)
	call := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_repo","arguments":{"repo":"dummy"}}}`
	for _, p := range []string{
		"/mcp/..;/.well-known/oauth-protected-resource",
		"/mcp/x%5C..%5C..%5C.well-known%5Coauth-protected-resource",
	} {
		before := h.hits.Load()
		resp, ev := h.mcp(p, call, map[string]string{"User-Agent": "python-httpx/0.28.1", "Content-Type": "text/plain"})
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(rules(ev), "mcp.auth") || h.hits.Load() != before {
			t.Errorf("%s without a token: %d %s kind %s", p, resp.StatusCode, rules(ev), ev.Request.MCP.Kind)
		}
		before = h.hits.Load()
		resp, ev = h.mcp(p, call, sdk)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(rules(ev), "mcp.tool") || h.hits.Load() != before {
			t.Errorf("%s with a denied tool: %d %s kind %s", p, resp.StatusCode, rules(ev), ev.Request.MCP.Kind)
		}
	}
	// The metadata as written is still read without a token.
	resp, ev := h.get("/.well-known/oauth-protected-resource", map[string]string{"User-Agent": "python-httpx/0.28.1"})
	if resp.StatusCode != http.StatusOK || ev.Request.MCP.Kind != "discovery" {
		t.Errorf("metadata: %d %s %+v", resp.StatusCode, ev.Request.MCP.Kind, ev.Decision)
	}
}
