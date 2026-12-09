package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/clientmeta"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/state"
)

const mcpYAML = `dashboard:
  listen: 127.0.0.1:0
  hosts: [dash.example.com]
  user_header: X-User
  groups_header: X-Groups
  roles: {operator: [ops], viewer: [staff]}
  mcp:
    listen: 127.0.0.1:0
    url: https://mcp.example.com/mcp
    write: true
    registration: true
`

type mcpEnv struct {
	*env
	cfg  atomic.Pointer[config.Config]
	mcp  *httptest.Server
	dash *httptest.Server
}

func setupMCP(t *testing.T) *mcpEnv {
	t.Helper()
	return setupMCPWith(t, mcpYAML)
}

func setupMCPWith(t *testing.T, conf string) *mcpEnv {
	t.Helper()
	e := &mcpEnv{env: setupWith(t, conf)}
	e.cfg.Store(e.a.Config())
	e.a.Config = e.cfg.Load
	var err error
	if e.a.MCP, err = state.NewMCP(nil); err != nil {
		t.Fatal(err)
	}
	e.a.MCPKey = []byte("test key")
	e.a.ClientMeta = clientmeta.New(nil)
	e.mcp = httptest.NewServer(e.a.MCPHandler())
	e.dash = httptest.NewServer(e.a.DashboardHandler())
	t.Cleanup(e.mcp.Close)
	t.Cleanup(e.dash.Close)
	return e
}

// do sends a request to the MCP listener as mcp.example.com.
func (e *mcpEnv) do(method, path string, header http.Header, body string) (*http.Response, []byte) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.mcp.URL+path, strings.NewReader(body))
	req.Host = "mcp.example.com"
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

// browse asks the dashboard as a person behind the login proxy.
func (e *mcpEnv) browse(method, target, user, groups string, form url.Values, header http.Header) (*http.Response, string) {
	e.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, e.dash.URL+target, body)
	req.Host = "dash.example.com"
	if user != "" {
		req.Header.Set("X-User", user)
	}
	if groups != "" {
		req.Header.Set("X-Groups", groups)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range header {
		req.Header[k] = v
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, string(data)
}

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-abcdefgh"

func authorizeQuery(clientID, redirect, scope string) url.Values {
	return url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect},
		"code_challenge": {pkceS256(verifier)}, "code_challenge_method": {"S256"},
		"state": {"xyz"}, "resource": {"https://mcp.example.com/mcp"}, "scope": {scope},
	}
}

var consentRe = regexp.MustCompile(`name="consent" value="([^"]+)"`)
var refreshRe = regexp.MustCompile(`url=([^"]+)"`)

// goRe finds the link a sign-in page offers to go on.
var goRe = regexp.MustCompile(`auth__go" href="([^"]+)"`)

// allow walks the consent page as user and returns where it sends the
// browser back to.
func (e *mcpEnv) allow(q url.Values, user, groups string, operate bool) *url.URL {
	e.t.Helper()
	var ticks []string
	if operate {
		ticks = append(ticks, "operate")
	}
	return e.allowTicked(q, user, groups, ticks...)
}

// allowTicked walks the consent page as user with the scopes ticked
// (operate, propose).
func (e *mcpEnv) allowTicked(q url.Values, user, groups string, ticks ...string) *url.URL {
	e.t.Helper()
	resp, page := e.browse("GET", "/oauth/authorize?"+q.Encode(), user, groups, nil, nil)
	m := consentRe.FindStringSubmatch(page)
	if resp.StatusCode != 200 || m == nil {
		e.t.Fatalf("consent page: %d %s", resp.StatusCode, page)
	}
	form := url.Values{"consent": {html.UnescapeString(m[1])}, "decision": {"allow"}}
	for _, k := range ticks {
		form.Set(k, "on")
	}
	resp, page = e.browse("POST", "/oauth/authorize?"+q.Encode(), user, groups, form,
		http.Header{"Origin": {"null"}, "Sec-Fetch-Site": {"same-origin"}}) // as a browser sends it under Referrer-Policy no-referrer
	m = refreshRe.FindStringSubmatch(page)
	if resp.StatusCode != 200 || m == nil {
		e.t.Fatalf("allowed: %d %s", resp.StatusCode, page)
	}
	u, err := url.Parse(html.UnescapeString(m[1]))
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *mcpEnv) register(redirect string) string {
	e.t.Helper()
	resp, data := e.do("POST", "/oauth/register", http.Header{"Content-Type": {"application/json"}},
		`{"client_name":"Test client","redirect_uris":["`+redirect+`"],"token_endpoint_auth_method":"none"}`)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	id, _ := out["client_id"].(string)
	if resp.StatusCode != 201 || id == "" {
		e.t.Fatalf("register: %d %s", resp.StatusCode, data)
	}
	return id
}

func (e *mcpEnv) token(form url.Values) (int, map[string]any) {
	e.t.Helper()
	resp, data := e.do("POST", "/oauth/token", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, form.Encode())
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out
}

// signIn runs the whole flow for user and returns the tokens.
func (e *mcpEnv) signIn(user, groups string, scope string, operate bool) (clientID, access, refresh string) {
	e.t.Helper()
	var ticks []string
	if operate {
		ticks = append(ticks, "operate")
	}
	return e.signInTicked(user, groups, scope, ticks...)
}

// signInTicked runs the whole flow for user with the scopes ticked.
func (e *mcpEnv) signInTicked(user, groups string, scope string, ticks ...string) (clientID, access, refresh string) {
	e.t.Helper()
	redirect := "https://client.example.org/cb"
	clientID = e.register(redirect)
	back := e.allowTicked(authorizeQuery(clientID, redirect, scope), user, groups, ticks...)
	if back.Query().Get("state") != "xyz" || back.Query().Get("iss") != "https://mcp.example.com" || back.Host != "client.example.org" {
		e.t.Fatalf("sent back to %s", back)
	}
	code, out := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "redirect_uri": {redirect},
		"client_id": {clientID}, "code_verifier": {verifier}, "resource": {"https://mcp.example.com/mcp"}})
	if code != 200 || out["token_type"] != "Bearer" {
		e.t.Fatalf("token: %d %v", code, out)
	}
	return clientID, out["access_token"].(string), out["refresh_token"].(string)
}

func (e *mcpEnv) rpc(access string, header http.Header, msg string) (int, map[string]any) {
	e.t.Helper()
	h := http.Header{"Authorization": {"Bearer " + access}, "Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"}}
	for k, v := range header {
		h[k] = v
	}
	resp, data := e.do("POST", "/mcp", h, msg)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out
}

func toolResult(t *testing.T, out map[string]any) (map[string]any, bool) {
	t.Helper()
	res, _ := out["result"].(map[string]any)
	if res == nil {
		t.Fatalf("no result: %v", out)
	}
	isErr, _ := res["isError"].(bool)
	sc, _ := res["structuredContent"].(map[string]any)
	return sc, isErr
}

// The metadata a client discovers, and the challenge without a token.
func TestMCPDiscovery(t *testing.T) {
	e := setupMCP(t)
	resp, data := e.do("POST", "/mcp", http.Header{"Content-Type": {"application/json"}}, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"),
		`resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("no token: %d %v %s", resp.StatusCode, resp.Header, data)
	}
	// The challenge names every scope offered: a client asks for those, and
	// a grant to read alone would never see the tools to step up to.
	if h := resp.Header.Get("WWW-Authenticate"); !strings.Contains(h, `scope="tempeh:read tempeh:operate"`) {
		t.Errorf("challenge: %s", h)
	}
	p := setupMCPWith(t, proposeYAML)
	if resp, _ := p.do("POST", "/mcp", http.Header{"Content-Type": {"application/json"}}, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`); !strings.Contains(resp.Header.Get("WWW-Authenticate"), `scope="tempeh:read tempeh:operate tempeh:propose"`) {
		t.Errorf("challenge with propose: %s", resp.Header.Get("WWW-Authenticate"))
	}
	r := setupMCPWith(t, strings.Replace(mcpYAML, "    write: true\n", "", 1))
	if resp, _ := r.do("POST", "/mcp", http.Header{"Content-Type": {"application/json"}}, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`); !strings.Contains(resp.Header.Get("WWW-Authenticate"), `scope="tempeh:read"`) {
		t.Errorf("challenge to read only: %s", resp.Header.Get("WWW-Authenticate"))
	}
	_, data = e.do("GET", "/.well-known/oauth-protected-resource/mcp", nil, "")
	var prm map[string]any
	_ = json.Unmarshal(data, &prm)
	if prm["resource"] != "https://mcp.example.com/mcp" || prm["authorization_servers"].([]any)[0] != "https://mcp.example.com" {
		t.Fatalf("protected resource metadata: %s", data)
	}
	_, data = e.do("GET", "/.well-known/oauth-authorization-server", nil, "")
	var as map[string]any
	_ = json.Unmarshal(data, &as)
	if as["issuer"] != "https://mcp.example.com" || as["authorization_endpoint"] != "https://dash.example.com/oauth/authorize" ||
		as["client_id_metadata_document_supported"] != true || as["authorization_response_iss_parameter_supported"] != true ||
		as["registration_endpoint"] != "https://mcp.example.com/oauth/register" ||
		!strings.Contains(string(data), `"S256"`) || strings.Contains(string(data), `"plain"`) {
		t.Fatalf("server metadata: %s", data)
	}
	// Another name pointed here, a page of another site, a GET.
	req, _ := http.NewRequest("GET", e.mcp.URL+"/.well-known/oauth-authorization-server", nil)
	req.Host = "evil.example"
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("other host: %d", r.StatusCode)
	}
	if r, _ := e.do("GET", "/.well-known/oauth-authorization-server", http.Header{"Origin": {"https://evil.example"}}, ""); r.StatusCode != 403 {
		t.Fatalf("other origin: %d", r.StatusCode)
	}
	if r, _ := e.do("GET", "/mcp", nil, ""); r.StatusCode != 405 {
		t.Fatalf("GET /mcp: %d", r.StatusCode)
	}
}

// The whole flow, both eras, the tools that read and act, and refreshing.
func TestMCPFlow(t *testing.T) {
	e := setupMCP(t)
	clientID, access, refresh := e.signIn("ada", "ops", "tempeh:read tempeh:operate", true)

	code, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	if res, _ := out["result"].(map[string]any); code != 200 || res["protocolVersion"] != "2025-06-18" || res["instructions"] == nil {
		t.Fatalf("initialize: %d %v", code, out)
	}
	code, out = e.rpc(access, http.Header{"MCP-Protocol-Version": {"2025-06-18"}}, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	list, _ := json.Marshal(out)
	if code != 200 || !strings.Contains(string(list), `"tempeh_ban"`) || !strings.Contains(string(list), `"tempeh_search_decisions"`) {
		t.Fatalf("tools/list: %d %s", code, list)
	}
	if strings.Contains(string(list), "resultType") {
		t.Fatal("an older client gets no resultType")
	}

	// 2026-07-28: version in _meta and the header, method in a header.
	modern := `{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	code, out = e.rpc(access, http.Header{"MCP-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {"server/discover"}}, modern)
	if res, _ := out["result"].(map[string]any); code != 200 || res["resultType"] != "complete" || res["supportedVersions"] == nil {
		t.Fatalf("discover: %d %v", code, out)
	}
	if code, out = e.rpc(access, http.Header{"MCP-Protocol-Version": {"2025-11-25"}, "Mcp-Method": {"server/discover"}}, modern); code != 400 ||
		out["error"].(map[string]any)["code"].(float64) != rpcHeaderMismatch {
		t.Fatalf("header mismatch: %d %v", code, out)
	}
	bad := strings.Replace(modern, "2026-07-28", "2099-01-01", 1)
	if code, out = e.rpc(access, http.Header{"MCP-Protocol-Version": {"2099-01-01"}, "Mcp-Method": {"server/discover"}}, bad); code != 400 ||
		out["error"].(map[string]any)["code"].(float64) != rpcUnsupported {
		t.Fatalf("unknown version: %d %v", code, out)
	}

	// Reading.
	call := func(name, args string) (map[string]any, bool) {
		t.Helper()
		_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
		return toolResult(t, out)
	}
	if sc, isErr := call("tempeh_status", `{}`); isErr || sc["untrusted"] == nil {
		t.Fatalf("status: %v", sc)
	}
	if _, isErr := call("tempeh_search_decisions", `{"query":"action:block","limit":5}`); isErr {
		t.Fatal("search")
	}
	if _, isErr := call("tempeh_search_decisions", `{"limit":500}`); !isErr {
		t.Fatal("a limit over 50")
	}
	if _, isErr := call("tempeh_status", `{"x":1}`); !isErr {
		t.Fatal("an unknown argument")
	}
	if sc, isErr := call("tempeh_attacks", `{}`); isErr {
		t.Fatalf("attacks: %v", sc)
	}
	if _, isErr := call("tempeh_attacks", `{"id":"nope"}`); !isErr {
		t.Fatal("an attack that is not there")
	}

	// Acting, the safe way only.
	if sc, isErr := call("tempeh_ban", `{"address":"8.8.8.8","duration":"1h","reason":"test"}`); isErr {
		t.Fatalf("ban: %v", sc)
	}
	found := false
	for _, b := range e.a.Edge.Bans.List() {
		found = found || b.Value == "8.8.8.8" && strings.HasPrefix(b.Reason, "MCP: ")
	}
	if !found {
		t.Fatal("the ban is not there")
	}
	for _, refused := range []string{
		`{"address":"10.0.0.0/8","duration":"1h","reason":"x"}`,     // private
		`{"address":"8.8.0.0/16","duration":"1h","reason":"x"}`,     // wider than a /24
		`{"address":"127.0.0.1","duration":"1h","reason":"x"}`,      // the caller, loopback
		`{"address":"8.8.4.4","duration":"30d","reason":"x"}`,       // longer than a week
		`{"address":"8.8.4.4","duration":"permanent","reason":"x"}`, // no end
		`{"address":"2001:4860::/32","duration":"1h","reason":"x"}`, // wider than a /48
	} {
		if sc, isErr := call("tempeh_ban", refused); !isErr {
			t.Fatalf("%s passed: %v", refused, sc)
		}
	}
	if sc, isErr := call("tempeh_challenge_everyone", `{"host":"all","minutes":90,"reason":"x"}`); !isErr {
		t.Fatalf("more than an hour: %v", sc)
	}

	// Refreshing: rotated, repeated at once the same, later a reuse ends it.
	code, out = e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}})
	if code != 200 {
		t.Fatalf("refresh: %d %v", code, out)
	}
	next := out["refresh_token"].(string)
	code, again := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}})
	if code != 200 || again["refresh_token"] != next || again["access_token"] != out["access_token"] {
		t.Fatalf("repeated refresh: %d %v", code, again)
	}
	if code, _ := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {next}, "client_id": {"dcr_other"}}); code != 400 {
		t.Fatalf("another client's refresh: %d", code)
	}
	code, out = e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {next}, "client_id": {clientID}, "scope": {"tempeh:read"}})
	if code != 200 || out["scope"] != "tempeh:read" {
		t.Fatalf("narrowed refresh: %d %v", code, out)
	}
	_, out2 := e.rpc(out["access_token"].(string), nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if l, _ := json.Marshal(out2); strings.Contains(string(l), `"tempeh_ban"`) {
		t.Fatalf("a narrowed grant still lists the tools that act: %s", l)
	}
}

// A viewer is never offered the scope to act; a call that acts asks for it.
func TestMCPViewer(t *testing.T) {
	e := setupMCP(t)
	q := authorizeQuery(e.register("https://client.example.org/cb"), "https://client.example.org/cb", "tempeh:read tempeh:operate")
	_, page := e.browse("GET", "/oauth/authorize?"+q.Encode(), "vera", "staff", nil, nil)
	if strings.Contains(page, `name="operate"`) || !strings.Contains(page, "That takes the operator role") {
		t.Fatalf("a viewer's consent: %s", page)
	}
	_, access, _ := e.signIn("vera", "staff", "tempeh:read tempeh:operate", true)
	resp, data := e.do("POST", "/mcp", http.Header{"Authorization": {"Bearer " + access}, "Content-Type": {"application/json"}},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tempeh_ban","arguments":{"address":"8.8.8.8","duration":"1h","reason":"x"}}}`)
	if resp.StatusCode != 403 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `error="insufficient_scope"`) {
		t.Fatalf("a viewer acting: %d %s", resp.StatusCode, data)
	}
	// The role goes: so does the access, at the next call.
	c := *e.a.Config()
	c.Dashboard.Roles = config.Roles{Operator: []string{"ops"}, Viewer: []string{"others"}}
	e.cfg.Store(&c)
	resp, _ = e.do("POST", "/mcp", http.Header{"Authorization": {"Bearer " + access}, "Content-Type": {"application/json"}},
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "access withdrawn") {
		t.Fatalf("after the role went: %d", resp.StatusCode)
	}
}

// What a client or another page might try at the authorization endpoint.
func TestMCPAuthorizeAttacks(t *testing.T) {
	e := setupMCP(t)
	redirect := "https://client.example.org/cb"
	id := e.register(redirect)

	// A redirect the client does not list: a page, never a redirect.
	q := authorizeQuery(id, "https://evil.example/cb", "")
	resp, page := e.browse("GET", "/oauth/authorize?"+q.Encode(), "ada", "ops", nil, nil)
	if resp.StatusCode != 400 || strings.Contains(page, "evil.example") && strings.Contains(page, "refresh") {
		t.Fatalf("foreign redirect: %d %s", resp.StatusCode, page)
	}
	// An unknown client.
	q = authorizeQuery("dcr_00000000000000000000000000000000", redirect, "")
	if resp, _ := e.browse("GET", "/oauth/authorize?"+q.Encode(), "ada", "ops", nil, nil); resp.StatusCode != 400 {
		t.Fatalf("unknown client: %d", resp.StatusCode)
	}
	// No PKCE, plain PKCE, another resource, prompt=none: back to the
	// client with an error, but only on the person's click. Only the
	// client's own registration vouches for where it sends people, and the
	// dashboard must not move them there by itself (RFC 9700 4.11.2).
	errs := map[string]func(url.Values){
		"no pkce":    func(v url.Values) { v.Del("code_challenge") },
		"plain":      func(v url.Values) { v.Set("code_challenge_method", "plain") },
		"resource":   func(v url.Values) { v.Set("resource", "https://other.example/mcp") },
		"token flow": func(v url.Values) { v.Set("response_type", "token") },
		"prompt":     func(v url.Values) { v.Set("prompt", "none") },
	}
	for name, edit := range errs {
		q := authorizeQuery(id, redirect, "")
		edit(q)
		_, page := e.browse("GET", "/oauth/authorize?"+q.Encode(), "ada", "ops", nil, nil)
		if refreshRe.MatchString(page) {
			t.Fatalf("%s: the dashboard moves on by itself: %s", name, page)
		}
		m := goRe.FindStringSubmatch(page)
		if m == nil || !strings.Contains(page, "client.example.org") {
			t.Fatalf("%s: no way back: %s", name, page)
		}
		back, _ := url.Parse(html.UnescapeString(m[1]))
		if back.Host != "client.example.org" || back.Query().Get("error") == "" || back.Query().Get("iss") != "https://mcp.example.com" || back.Query().Get("code") != "" {
			t.Fatalf("%s: %s", name, back)
		}
	}
	// A client dashboard.mcp.clients lists is trusted with its answers.
	c := *e.a.Config()
	c.Dashboard.MCP.Clients = []string{"client.example.org"}
	e.cfg.Store(&c)
	q = authorizeQuery(id, redirect, "")
	q.Set("prompt", "none")
	if _, page := e.browse("GET", "/oauth/authorize?"+q.Encode(), "ada", "ops", nil, nil); !refreshRe.MatchString(page) {
		t.Fatalf("a listed client's error does not move on: %s", page)
	}
	c.Dashboard.MCP.Clients = nil
	e.cfg.Store(&c)
	// A parameter twice.
	raw := authorizeQuery(id, redirect, "").Encode() + "&redirect_uri=" + url.QueryEscape("https://evil.example/cb")
	if resp, _ := e.browse("GET", "/oauth/authorize?"+raw, "ada", "ops", nil, nil); resp.StatusCode != 400 {
		t.Fatalf("a parameter twice: %d", resp.StatusCode)
	}

	// The consent form: from another site, for another person, without a token.
	q = authorizeQuery(id, redirect, "")
	_, page = e.browse("GET", "/oauth/authorize?"+q.Encode(), "ada", "ops", nil, nil)
	tok := html.UnescapeString(consentRe.FindStringSubmatch(page)[1])
	post := func(user string, form url.Values, h http.Header) int {
		resp, _ := e.browse("POST", "/oauth/authorize?"+q.Encode(), user, "ops", form, h)
		return resp.StatusCode
	}
	same := http.Header{"Origin": {"https://dash.example.com"}, "Sec-Fetch-Site": {"same-origin"}}
	if c := post("ada", url.Values{"consent": {tok}, "decision": {"allow"}}, http.Header{"Origin": {"https://evil.example"}, "Sec-Fetch-Site": {"cross-site"}}); c != 403 {
		t.Fatalf("cross-site post: %d", c)
	}
	if c := post("bob", url.Values{"consent": {tok}, "decision": {"allow"}}, same); c != 403 {
		t.Fatalf("another person's form: %d", c)
	}
	if c := post("ada", url.Values{"decision": {"allow"}}, same); c != 403 {
		t.Fatalf("no token: %d", c)
	}
	q2 := authorizeQuery(id, redirect, "tempeh:read tempeh:operate")
	resp, _ = e.browse("POST", "/oauth/authorize?"+q2.Encode(), "ada", "ops", url.Values{"consent": {tok}, "decision": {"allow"}}, same)
	if resp.StatusCode != 403 {
		t.Fatalf("a token for another request: %d", resp.StatusCode)
	}
	// Someone the proxy did not name.
	if resp, _ := e.browse("GET", "/oauth/authorize?"+q.Encode(), "", "ops", nil, nil); resp.StatusCode != 403 {
		t.Fatalf("no user header: %d", resp.StatusCode)
	}
}

// What a client might try at the token endpoint and the MCP endpoint.
func TestMCPTokenAttacks(t *testing.T) {
	e := setupMCP(t)
	redirect := "https://client.example.org/cb"
	id := e.register(redirect)
	back := e.allow(authorizeQuery(id, redirect, ""), "ada", "ops", false)
	code := back.Query().Get("code")
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "client_id": {id}, "code_verifier": {verifier}}

	wrong := url.Values{}
	for k, v := range form {
		wrong[k] = v
	}
	wrong.Set("code_verifier", strings.Repeat("a", 43))
	if c, out := e.token(wrong); c != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", c, out)
	}
	if c, _ := e.token(form); c != 400 {
		t.Fatalf("a code is good for one try: %d", c)
	}

	back = e.allow(authorizeQuery(id, redirect, ""), "ada", "ops", false)
	form.Set("code", back.Query().Get("code"))
	if c, _ := e.token(form); c != 200 {
		t.Fatalf("token: %d", c)
	}
	if c, _ := e.token(form); c != 400 {
		t.Fatalf("the code again: %d", c)
	}
	if len(e.a.MCP.Grants()) != 0 {
		t.Fatal("a code used twice must end its grant")
	}
	for name, f := range map[string]url.Values{
		"secret":    {"grant_type": {"authorization_code"}, "client_id": {id}, "client_secret": {"x"}},
		"password":  {"grant_type": {"password"}, "client_id": {id}},
		"no client": {"grant_type": {"authorization_code"}, "code": {"x"}},
		"resource":  {"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {"x"}, "resource": {"https://other.example/"}},
	} {
		if c, _ := e.token(f); c < 400 {
			t.Fatalf("%s: %d", name, c)
		}
	}
	if resp, _ := e.do("POST", "/oauth/token?code=x", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, form.Encode()); resp.StatusCode != 400 {
		t.Fatalf("parameters in the URL: %d", resp.StatusCode)
	}

	_, access, _ := e.signIn("ada", "ops", "", false)
	h := http.Header{"Content-Type": {"application/json"}}
	if resp, _ := e.do("POST", "/mcp?access_token="+access, h, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); resp.StatusCode != 401 {
		t.Fatalf("token in the URL: %d", resp.StatusCode)
	}
	if c, out := e.rpc(access, nil, `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`); c != 400 || out["error"] == nil {
		t.Fatalf("batch: %d", c)
	}
	if c, _ := e.rpc(access, nil, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); c != 202 {
		t.Fatalf("notification: %d", c)
	}
	if c, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`); c != 200 || out["error"] == nil {
		t.Fatalf("unknown method: %d %v", c, out)
	}
	if c, _ := e.rpc(access, http.Header{"MCP-Protocol-Version": {"1999-01-01"}}, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); c != 400 {
		t.Fatalf("an unknown version header: %d", c)
	}
	// Revoked: gone at once.
	resp, _ := e.do("POST", "/oauth/revoke", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, url.Values{"token": {access}}.Encode())
	if resp.StatusCode != 200 {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	if c, _ := e.rpc(access, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); c != 401 {
		t.Fatalf("after revoking: %d", c)
	}
}

// Untrusted text reaches the model cleaned: no control or bidi characters,
// no endless strings.
func TestMCPClean(t *testing.T) {
	got := clean(map[string]any{"ua": "curl‮\x1b[31m" + strings.Repeat("x", 600), "n": 3.0, "l": []any{"a​b"}}).(map[string]any)
	ua := got["ua"].(string)
	if strings.ContainsAny(ua, "‮\x1b") || len(ua) > maxToolString+4 || got["l"].([]any)[0] != "ab" || got["n"] != 3.0 {
		t.Fatalf("%q %v", ua, got)
	}
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(got)
}

// Review findings at the tool layer: an IPv4 network written as IPv6, a ban
// a person made, attack mode a person started or would be shortened.
func TestMCPToolLimits(t *testing.T) {
	e := setupMCP(t)
	_, access, _ := e.signIn("ada", "ops", "tempeh:read tempeh:operate", true)
	call := func(name, args string) (map[string]any, bool) {
		t.Helper()
		_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
		return toolResult(t, out)
	}
	for _, bad := range []string{"::ffff:128.0.0.0/97", "::ffff:0:0/96", "::ffff:8.8.0.0/112", "::ffff:127.0.0.1", "::7f00:1", "0.0.0.0/0", "8.8.8.8/0"} {
		if sc, isErr := call("tempeh_ban", `{"address":"`+bad+`","duration":"1h","reason":"x"}`); !isErr {
			t.Fatalf("%s passed: %v", bad, sc)
		}
	}
	if sc, isErr := call("tempeh_ban", `{"address":"::ffff:8.8.8.0/120","duration":"1h","reason":"x"}`); isErr {
		t.Fatalf("an IPv4 /24 written as IPv6: %v", sc)
	}
	found := false
	for _, b := range e.a.Edge.Bans.List() {
		found = found || b.Value == "8.8.8.0/24"
	}
	if !found {
		t.Fatalf("banned as %v", e.a.Edge.Bans.List())
	}

	// A ban a person made stays; one the client made goes.
	person, _ := e.a.Edge.Bans.Add("ip", "9.9.9.9", "by hand", time.Hour)
	if _, isErr := call("tempeh_unban", `{"ban_id":"`+person.ID+`"}`); !isErr {
		t.Fatal("lifted a person's ban")
	}
	var mine string
	for _, b := range e.a.Edge.Bans.List() {
		if b.Value == "8.8.8.0/24" {
			mine = b.ID
		}
	}
	if sc, isErr := call("tempeh_unban", `{"ban_id":"`+mine+`"}`); isErr {
		t.Fatalf("lifting its own ban: %v", sc)
	}

	// Attack mode a person started is theirs to end, and is never shortened.
	_ = e.a.Edge.Bypass.Set(state.Bypass{Host: state.AllHosts, Mode: state.ModeAttack, Until: time.Now().Add(2 * time.Hour), Reason: "by hand", Created: time.Now()})
	if _, isErr := call("tempeh_challenge_everyone", `{"host":"all","minutes":5,"reason":"x"}`); !isErr {
		t.Fatal("shortened attack mode")
	}
	if _, isErr := call("tempeh_challenge_everyone", `{"host":"all","minutes":60,"reason":"x"}`); !isErr {
		t.Fatal("took over a person's attack mode (and could end it next)")
	}
	if _, isErr := call("tempeh_end_bypass", `{"host":"all"}`); !isErr {
		t.Fatal("ended a person's attack mode")
	}
	// A waiting room a person, or tempeh by itself, opened is not taken
	// over with attack mode (to be ended next).
	for _, reason := range []string{"by hand", "upstream overloaded: upstream errors: 100%"} {
		_ = e.a.Edge.Bypass.Set(state.Bypass{Host: state.AllHosts, Mode: state.ModeWait, Until: time.Now().Add(time.Hour), Reason: reason, Created: time.Now()})
		if _, isErr := call("tempeh_challenge_everyone", `{"host":"all","minutes":5,"reason":"x"}`); !isErr {
			t.Fatalf("took over a waiting room (%s)", reason)
		}
		if b, _ := e.a.bypassOf("all"); b.Mode != state.ModeWait || b.Reason != reason {
			t.Fatalf("the waiting room became %+v", b)
		}
	}
	// Nor one for all hosts or a *.domain, by attack mode for a host under
	// it, which would go over it there; a person's on another domain, or
	// on a host under the one named, is no matter.
	for _, wide := range []string{state.AllHosts, "*.example.com"} {
		e.a.Edge.Bypass.Remove(state.AllHosts)
		_ = e.a.Edge.Bypass.Set(state.Bypass{Host: wide, Mode: state.ModeWait, Until: time.Now().Add(time.Hour), Reason: "by hand", Created: time.Now()})
		for _, host := range []string{"shop.example.com", "*.shop.example.com"} {
			if _, isErr := call("tempeh_challenge_everyone", `{"host":"`+host+`","minutes":5,"reason":"x"}`); !isErr {
				t.Fatalf("attack mode on %s over a person's waiting room on %s", host, wide)
			}
		}
		if b, _ := e.a.Edge.Bypass.Active("shop.example.com"); b.Host != wide || b.Mode != state.ModeWait {
			t.Fatalf("in effect for shop.example.com: %+v", b)
		}
		e.a.Edge.Bypass.Remove(wide)
	}
	for _, other := range []string{"*.example.org", "shop.example.com"} {
		_ = e.a.Edge.Bypass.Set(state.Bypass{Host: other, Mode: state.ModeWait, Until: time.Now().Add(time.Hour), Reason: "by hand", Created: time.Now()})
	}
	if sc, isErr := call("tempeh_challenge_everyone", `{"host":"*.example.com","minutes":5,"reason":"x"}`); isErr {
		t.Fatalf("attack mode beside a person's waiting rooms elsewhere: %v", sc)
	}
	// An MCP client's own on all hosts: attack mode for one host over it.
	_ = e.a.Edge.Bypass.Set(state.Bypass{Host: state.AllHosts, Mode: state.ModeAttack, Until: time.Now().Add(2 * time.Hour), Reason: mcpReason + "y", Created: time.Now()})
	if sc, isErr := call("tempeh_challenge_everyone", `{"host":"blog.example.net","minutes":5,"reason":"x"}`); isErr {
		t.Fatalf("attack mode for a host under an MCP client's own: %v", sc)
	}
	for _, k := range []string{"*.example.org", "shop.example.com", "*.example.com", "blog.example.net"} {
		e.a.Edge.Bypass.Remove(k)
	}
	// A bypass (protection off) any client may end.
	_ = e.a.Edge.Bypass.Set(state.Bypass{Host: state.AllHosts, Until: time.Now().Add(time.Hour), Reason: "by hand", Created: time.Now()})
	if sc, isErr := call("tempeh_end_bypass", `{"host":"all"}`); isErr {
		t.Fatalf("ending a bypass: %v", sc)
	}
}

// A flood of addresses does not lock grants out; an IPv6 /64 counts once.
func TestMCPRateTables(t *testing.T) {
	var l mcpLimits
	now := time.Now()
	if !l.grants.allow("call:g", 5, time.Minute, now) {
		t.Fatal("first call")
	}
	for i := range maxRateKeys + 50 {
		l.addrs.allow(fmt.Sprintf("oauth:%d", i), 30, time.Minute, now)
	}
	if !l.grants.allow("call:g", 5, time.Minute, now) {
		t.Fatal("a flood of addresses locked a grant out")
	}
	if !l.addrs.allow("oauth:new", 30, time.Minute, now) {
		t.Fatal("a full table must make room, not refuse everyone")
	}
	a, _ := netip.ParseAddr("2001:db8:1:2:aaaa::1")
	b, _ := netip.ParseAddr("2001:db8:1:2:bbbb::2")
	if rateKey(a) != rateKey(b) {
		t.Fatal("one /64, two keys")
	}
}

// Tightening dashboard.mcp.clients stops a registered client's grant too.
func TestMCPAllowlistLater(t *testing.T) {
	e := setupMCP(t)
	_, access, _ := e.signIn("ada", "ops", "", false)
	c := *e.a.Config()
	c.Dashboard.MCP.Clients = []string{"claude.ai"}
	e.cfg.Store(&c)
	if code, _ := e.rpc(access, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code != 401 {
		t.Fatalf("a registered client off the list: %d", code)
	}
}

// Under privacy.addresses: pseudonymize a grant keeps no address of the
// person who allowed it: the stable pseudonym of their /24 or /48, which no
// MCP ban is wider than, so the guard still holds for their whole network.
func TestMCPConsentAddrPseudonymized(t *testing.T) {
	e := setupMCP(t)
	addr := netip.MustParseAddr("198.51.100.7")
	if got := e.a.consentAddr(addr); got != "198.51.100.7" {
		t.Errorf("without pseudonyms: %q", got)
	}
	plain := state.MCPGrant{ConsentAddr: "198.51.100.7"}
	if !e.a.consented(plain, netip.MustParsePrefix("198.51.100.0/24")) || e.a.consented(plain, netip.MustParsePrefix("198.51.100.8/32")) {
		t.Error("the address kept as it is guards itself only")
	}
	p, err := privacy.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	e.a.Edge.Privacy = p
	kept := e.a.consentAddr(addr)
	if !strings.HasPrefix(kept, "st-") || strings.Contains(kept, "198.51") {
		t.Fatalf("kept %q", kept)
	}
	g := state.MCPGrant{ConsentAddr: kept}
	for p, want := range map[string]bool{
		"198.51.100.7/32": true, "198.51.100.200/32": true, "198.51.100.128/25": true, "198.51.100.0/24": true,
		"198.51.101.7/32": false, "203.0.113.0/24": false,
	} {
		if got := e.a.consented(g, netip.MustParsePrefix(p)); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
	v6 := state.MCPGrant{ConsentAddr: e.a.consentAddr(netip.MustParseAddr("2001:db8:1:2::9"))}
	if !e.a.consented(v6, netip.MustParsePrefix("2001:db8:1:ff00::/56")) || e.a.consented(v6, netip.MustParsePrefix("2001:db8:2::/48")) {
		t.Error("IPv6: the /48 is guarded, and no other")
	}
	// The grant a consent makes keeps the pseudonym.
	e.signIn("ada", "ops", "", false)
	for _, gr := range e.a.MCP.Grants() {
		if gr.ConsentAddr == "" || !strings.HasPrefix(gr.ConsentAddr, "st-") {
			t.Errorf("grant keeps %q", gr.ConsentAddr)
		}
	}
	// Regression: with pseudonyms switched off again, the pseudonym matched
	// no address, and the client could ban where it was allowed from.
	e.a.Edge.Privacy = nil
	req := httptest.NewRequest("POST", "/mcp", nil)
	req.RemoteAddr = "192.0.2.1:1234"
	if _, _, err := e.a.banTarget(&toolCall{r: req, g: g}, "1.1.1.1"); err == nil || !strings.Contains(err.Error(), "allow the client again") {
		t.Errorf("a pseudonym's grant bans with pseudonyms off: %v", err)
	}
}

// Regression: a reload that takes dashboard.mcp.listen away leaves the
// listener up until the restart, and with dashboard.mcp gone so is its
// allow_from; the listener then answers nothing rather than everyone.
func TestMCPListenerOffAfterReload(t *testing.T) {
	e := setupMCP(t)
	_, access, refresh := e.signIn("ada", "ops", "", false)
	c := *e.a.Config()
	c.Dashboard.MCP.Listen = "" // url and the rest stay, as an edited file keeps them
	c.Dashboard.MCP.AllowFrom = nil
	e.cfg.Store(&c)
	if code, _ := e.rpc(access, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code != http.StatusNotFound {
		t.Fatalf("tools/list: %d", code)
	}
	if code, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}); code != http.StatusNotFound {
		t.Fatalf("refresh: %d %v", code, out)
	}
	for _, p := range []string{oauthMetadataPR, oauthMetadataAS} {
		if resp, _ := e.do("GET", p, nil, ""); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
	}
}

// tempeh_search_history: offered only with events.history; it searches the
// log system with the query and pages on with the cursor; a failed search
// is an error, and one client searches it a bounded number of times.
func TestMCPHistory(t *testing.T) {
	e := setupMCP(t)
	_, access, _ := e.signIn("ada", "ops", "tempeh:read", true)
	call := func(name, args string) (map[string]any, bool, string) {
		t.Helper()
		_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
		if out["error"] != nil {
			return nil, true, fmt.Sprint(out["error"])
		}
		sc, isErr := toolResult(t, out)
		text, _ := json.Marshal(out)
		return sc, isErr, string(text)
	}
	listed := func() bool {
		_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		list, _ := json.Marshal(out)
		return strings.Contains(string(list), `"tempeh_search_history"`)
	}
	if listed() {
		t.Fatal("offered without events.history")
	}
	if _, isErr, _ := call("tempeh_search_history", `{}`); !isErr {
		t.Fatal("called without events.history")
	}

	old := time.Now().Add(-72 * time.Hour)
	st := &stubHistory{held: []events.Event{
		{Request: engine.Request{ID: "old1", Time: old, ClientIP: "203.0.113.7", Host: "shop.example.com", Path: "/wp-login.php"},
			Decision: engine.Decision{Action: engine.ActionBlock}, History: "graylog", Partial: true},
		{Request: engine.Request{ID: "old2", Time: old, ClientIP: "198.51.100.1", Host: "shop.example.com", Path: "/"},
			Decision: engine.Decision{Action: engine.ActionAllow}, History: "graylog", Partial: true},
	}}
	e.a.History = st
	if !listed() {
		t.Fatal("not offered with events.history")
	}
	sc, isErr, text := call("tempeh_search_history", `{"query":"action:block","limit":5}`)
	if isErr || !strings.Contains(text, "old1") || strings.Contains(text, "old2") || !strings.Contains(text, `"cursor":"next"`) {
		t.Fatalf("search: %v %s", isErr, text)
	}
	if sc["untrusted"] == nil || st.got.Limit != 5 || st.got.Match == "" {
		t.Errorf("result %v, asked %+v", sc, st.got)
	}
	if _, isErr, _ := call("tempeh_search_history", `{"cursor":"next"}`); isErr || st.got.Cursor != "next" {
		t.Errorf("the cursor: %+v", st.got)
	}
	st.err = fmt.Errorf("graylog: 401 Unauthorized")
	st.held = nil
	if _, isErr, text := call("tempeh_search_history", `{}`); !isErr || !strings.Contains(text, "401") {
		t.Errorf("a failed search: %s", text)
	}
	st.err = nil
	for range historySearches {
		call("tempeh_search_history", `{}`)
	}
	if _, isErr, text := call("tempeh_search_history", `{}`); !isErr || !strings.Contains(text, "an hour") {
		t.Errorf("past the bound: %s", text)
	}
}
