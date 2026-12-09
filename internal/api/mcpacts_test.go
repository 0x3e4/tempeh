package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// mcpCaller signs ada in with the scope to act and calls tools with it.
func (e *mcpEnv) mcpCaller() func(name, args string) (map[string]any, bool) {
	e.t.Helper()
	_, access, _ := e.signIn("ada", "ops", "tempeh:read tempeh:operate", true)
	return func(name, args string) (map[string]any, bool) {
		e.t.Helper()
		_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
		return toolResult(e.t, out)
	}
}

// The waiting room opens for at most an hour, as an MCP client's, which
// it may end; it never goes over an attack mode (whoever started it), nor
// takes over or shortens a waiting room a person or tempeh opened.
func TestMCPWaitingRoom(t *testing.T) {
	e := setupMCP(t)
	call := e.mcpCaller()
	if _, isErr := call("tempeh_open_waiting_room", `{"host":"shop.example.com","minutes":61,"reason":"x"}`); !isErr {
		t.Fatal("more than an hour")
	}
	if sc, isErr := call("tempeh_open_waiting_room", `{"host":"shop.example.com","minutes":30,"reason":"launch"}`); isErr {
		t.Fatalf("open: %v", sc)
	}
	b, _ := e.a.bypassOf("shop.example.com")
	if b.Mode != state.ModeWait || !strings.HasPrefix(b.Reason, mcpReason) || b.Until.After(time.Now().Add(31*time.Minute)) {
		t.Fatalf("opened as %+v", b)
	}
	if _, isErr := call("tempeh_open_waiting_room", `{"host":"shop.example.com","minutes":5,"reason":"x"}`); !isErr {
		t.Fatal("shortened its own waiting room")
	}
	if sc, isErr := call("tempeh_end_bypass", `{"host":"shop.example.com"}`); isErr {
		t.Fatalf("ending its own waiting room: %v", sc)
	}

	// Never in place of attack mode, an MCP client's own included, on the
	// host or above it.
	for _, wide := range []string{"shop.example.com", "*.example.com", state.AllHosts} {
		for _, reason := range []string{"by hand", mcpReason + "y"} {
			_ = e.a.Edge.Bypass.Set(state.Bypass{Host: wide, Mode: state.ModeAttack, Until: time.Now().Add(time.Hour), Reason: reason, Created: time.Now()})
			if _, isErr := call("tempeh_open_waiting_room", `{"host":"shop.example.com","minutes":5,"reason":"x"}`); !isErr {
				t.Fatalf("a waiting room in place of attack mode on %s (%s)", wide, reason)
			}
			if a, _ := e.a.Edge.Bypass.Active("shop.example.com"); a.Mode != state.ModeAttack {
				t.Fatalf("in effect: %+v", a)
			}
			e.a.Edge.Bypass.Remove(wide)
		}
	}
	// A person's or tempeh's own waiting room stays theirs.
	for _, reason := range []string{"by hand", "upstream overloaded: upstream errors: 100%"} {
		_ = e.a.Edge.Bypass.Set(state.Bypass{Host: state.AllHosts, Mode: state.ModeWait, Until: time.Now().Add(10 * time.Minute), Reason: reason, Created: time.Now()})
		if _, isErr := call("tempeh_open_waiting_room", `{"host":"all","minutes":60,"reason":"x"}`); !isErr {
			t.Fatalf("took over a waiting room (%s)", reason)
		}
		if _, isErr := call("tempeh_end_bypass", `{"host":"all"}`); !isErr {
			t.Fatalf("ended a waiting room (%s)", reason)
		}
		e.a.Edge.Bypass.Remove(state.AllHosts)
	}
	// Over a bypass (protection off), more protection.
	_ = e.a.Edge.Bypass.Set(state.Bypass{Host: "shop.example.com", Until: time.Now().Add(time.Hour), Reason: "by hand", Created: time.Now()})
	if sc, isErr := call("tempeh_open_waiting_room", `{"host":"shop.example.com","minutes":5,"reason":"x"}`); isErr {
		t.Fatalf("over a bypass: %v", sc)
	}
}

// A purge takes one host the cache keeps, or a path prefix there; never
// every host or a *.domain at once, and the tool is offered only with a
// cache.
func TestMCPPurgeCache(t *testing.T) {
	without := setupMCP(t)
	_, access, _ := without.signIn("ada", "ops", "tempeh:read tempeh:operate", true)
	_, out := without.rpc(access, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if l, _ := json.Marshal(out); strings.Contains(string(l), "tempeh_purge_cache") {
		t.Fatal("offered without a cache")
	}

	e := setupMCPWith(t, mcpYAML+"cache:\n  hosts: [shop.example.com]\n")
	call := e.mcpCaller()
	_, access, _ = e.signIn("ada", "ops", "tempeh:read tempeh:operate", true)
	_, out = e.rpc(access, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if l, _ := json.Marshal(out); !strings.Contains(string(l), "tempeh_purge_cache") {
		t.Fatal("not offered with a cache")
	}
	for _, bad := range []string{
		`{"host":"*"}`, `{"host":"all"}`, `{"host":"*.example.com"}`, `{"host":"shop.example.com/x"}`,
		`{"host":"blog.example.com"}`,                 // not kept
		`{"host":"shop.example.com","path":"assets"}`, // not a path
		`{"host":"shop.example.com","path":"/a?b=1"}`, // a query
	} {
		if sc, isErr := call("tempeh_purge_cache", bad); !isErr {
			t.Fatalf("%s passed: %v", bad, sc)
		}
	}
	if len(e.a.Edge.CachePurges.List()) != 0 {
		t.Fatalf("purged: %+v", e.a.Edge.CachePurges.List())
	}
	if sc, isErr := call("tempeh_purge_cache", `{"host":"shop.example.com","path":"/assets/"}`); isErr {
		t.Fatalf("purge: %v", sc)
	}
	l := e.a.Edge.CachePurges.List()
	if len(l) != 1 || l[0].Host != "shop.example.com" || l[0].Path != "/assets/" {
		t.Fatalf("purges: %+v", l)
	}
}

// What the tools check on this worker's copy is checked again where the
// entry is set, under the lock: a request straight to the in-process
// endpoint (as after a stale copy) is refused too. Nobody else's reason
// may start as an MCP client's does, and an MCP client never turns
// protection off.
func TestMCPBypassCheckedWhereSet(t *testing.T) {
	e := setupMCPWith(t, proposeYAML) // with dashboard.actions
	_ = e.mcpCaller()
	grants := e.a.MCP.Grants()
	if len(grants) != 1 {
		t.Fatalf("grants: %d", len(grants))
	}
	g := grants[0]
	r := httptest.NewRequest("POST", "/mcp", nil)
	c := &toolCall{r: r, g: g, p: who{user: g.User, role: RoleOperator, auth: g.Auth, names: g.Names}}
	_ = e.a.Edge.Bypass.Set(state.Bypass{Host: "shop.example.com", Mode: state.ModeAttack, Until: time.Now().Add(time.Hour), Reason: "by hand", Created: time.Now()})
	if _, err := e.a.asGrant(c, "POST", "/api/bypass", BypassRequest{Host: "shop.example.com", TTL: "5m", Mode: state.ModeWait, Reason: mcpReason + "x"}); err == nil ||
		!strings.Contains(err.Error(), "not by an MCP client") {
		t.Fatalf("a waiting room over a person's attack mode, past the tool: %v", err)
	}
	if b, _ := e.a.bypassOf("shop.example.com"); b.Mode != state.ModeAttack || b.Reason != "by hand" {
		t.Fatalf("in effect: %+v", b)
	}
	if _, err := e.a.asGrant(c, "POST", "/api/bypass", BypassRequest{Host: "blog.example.com", TTL: "5m", Reason: mcpReason + "x"}); err == nil {
		t.Fatal("an MCP client turned protection off")
	}
	byPage := func(reason string) int {
		t.Helper()
		req, _ := http.NewRequest("POST", e.dash.URL+"/api/bypass", strings.NewReader(`{"host":"shop.example.com","ttl":"5m","mode":"attack","reason":"`+reason+`"}`))
		req.Host = "dash.example.com"
		req.Header = http.Header{"X-User": {"carol"}, "X-Groups": {"ops"}, "Tempeh-Action": {"1"}, "Origin": {"https://dash.example.com"},
			"Sec-Fetch-Site": {"same-origin"}, "Content-Type": {"application/json"}}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := byPage(mcpReason + "mine"); code != 400 {
		t.Fatalf("a person's reason as an MCP client's: %d", code)
	}
	if code := byPage("by hand, again"); code != 201 {
		t.Fatalf("a person's attack mode: %d", code)
	}
	// Ending it is checked where it is removed, too: the tool's look at
	// this worker's copy may be older than a person's attack mode put in
	// the MCP client's place on another worker.
	if _, err := e.a.asGrant(c, "DELETE", "/api/bypass/shop.example.com", nil); err == nil || !strings.Contains(err.Error(), "a person started attack mode") {
		t.Fatalf("a person's attack mode ended past the tool: %v", err)
	}
	if b, ok := e.a.bypassOf("shop.example.com"); !ok || b.Mode != state.ModeAttack {
		t.Fatalf("in effect: %+v", b)
	}
	// One an MCP client started, and a plain bypass, it ends.
	for _, b := range []state.Bypass{
		{Host: "blog.example.com", Mode: state.ModeWait, Reason: mcpReason + "busy"},
		{Host: "docs.example.com", Reason: "by hand"},
	} {
		b.Until, b.Created = time.Now().Add(time.Hour), time.Now()
		_ = e.a.Edge.Bypass.Set(b)
		if _, err := e.a.asGrant(c, "DELETE", "/api/bypass/"+b.Host, nil); err != nil {
			t.Fatalf("%s: %v", b.Host, err)
		}
		if _, ok := e.a.bypassOf(b.Host); ok {
			t.Fatalf("%s still in effect", b.Host)
		}
	}
	// A person ends their own on the dashboard as before.
	if found, err := e.a.Edge.Bypass.Remove("shop.example.com"); !found || err != nil {
		t.Fatalf("%v %v", found, err)
	}
}

// RemoveChecked asks its check about the entries as they are under the
// lock, removes nothing it refuses, and reports what was in effect.
func TestBypassRemoveChecked(t *testing.T) {
	b, err := state.NewBypasses("")
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Set(state.Bypass{Host: "shop.example.com", Mode: state.ModeAttack, Until: time.Now().Add(time.Hour)})
	no := errors.New("no")
	if found, err := b.RemoveChecked("shop.example.com", func(map[string]state.Bypass) error { return no }); !errors.Is(err, no) || !found {
		t.Fatalf("%v %v", found, err)
	}
	if len(b.List()) != 1 {
		t.Fatal("removed though refused")
	}
	if found, err := b.RemoveChecked("shop.example.com", func(map[string]state.Bypass) error { return nil }); err != nil || !found || len(b.List()) != 0 {
		t.Fatalf("%v %v %d", found, err, len(b.List()))
	}
	if found, err := b.RemoveChecked("shop.example.com", func(map[string]state.Bypass) error { return nil }); err != nil || found {
		t.Fatalf("nothing there: %v %v", found, err)
	}
}
