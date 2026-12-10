package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// features.waiting_room false: the admin API, the dashboard and the MCP
// tools neither show the waiting room nor change it; a room left open may
// still be closed, and attack mode is not touched.
func TestWaitingRoomTurnedOffAPI(t *testing.T) {
	e := setupMCPWith(t, proposeYAML)
	var err error
	if e.a.Edge.Bypass, err = state.NewBypasses(""); err != nil {
		t.Fatal(err)
	}
	_, access, _ := e.signInTicked("carol", "admins", "tempeh:read tempeh:operate tempeh:propose", "operate", "propose")
	tools := func() string {
		_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		b, _ := json.Marshal(out)
		return string(b)
	}
	if l := tools(); !strings.Contains(l, `"tempeh_open_waiting_room"`) || !strings.Contains(l, `"tempeh_waiting_rooms"`) {
		t.Fatalf("on: %s", l)
	}

	off := false
	e.a.Config().Features.WaitingRoom = &off
	l := tools()
	for _, name := range []string{"tempeh_waiting_rooms", "tempeh_open_waiting_room", "tempeh_propose_room_event"} {
		if strings.Contains(l, `"`+name+`"`) {
			t.Errorf("%s offered", name)
		}
	}
	if !strings.Contains(l, `"tempeh_ban"`) {
		t.Errorf("the other tools went too: %s", l)
	}
	_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tempeh_open_waiting_room","arguments":{"host":"shop.example.com","minutes":10,"reason":"x"}}}`)
	if b, _ := json.Marshal(out); !strings.Contains(string(b), "no tool") {
		t.Errorf("called: %s", b)
	}

	// The admin API.
	if code := e.call("GET", "/v1/rooms", "admin", nil, nil); code != 404 {
		t.Errorf("rooms: %d", code)
	}
	if code := e.call("PUT", "/v1/rooms/settings", "admin", []byte(`{"active":300}`), nil); code != 404 {
		t.Errorf("settings: %d", code)
	}
	if code := e.call("PUT", "/v1/rooms/except", "admin", []byte(`{"except":["/health"]}`), nil); code != 404 {
		t.Errorf("except: %d", code)
	}
	if code := e.call("POST", "/v1/bypass", "admin", []byte(`{"host":"shop.example.com","ttl":"1h","mode":"wait","reason":"launch"}`), nil); code != 404 {
		t.Errorf("a waiting room opened: %d", code)
	}
	if _, ok := e.a.Edge.Bypass.Active("shop.example.com"); ok {
		t.Error("in effect")
	}
	if code := e.call("POST", "/v1/bypass", "admin", []byte(`{"host":"shop.example.com","ttl":"1h","mode":"attack","reason":"bots"}`), nil); code != 201 {
		t.Errorf("attack mode: %d", code)
	}
	// One left open from before may be closed.
	_ = e.a.Edge.Bypass.Set(state.Bypass{Host: "blog.example.com", Mode: state.ModeWait, Until: time.Now().Add(time.Hour)})
	if code := e.call("DELETE", "/v1/bypass/blog.example.com", "admin", nil, nil); code != 204 {
		t.Errorf("closing one left open: %d", code)
	}

	// The dashboard is told.
	rr := httptest.NewRecorder()
	e.a.actions(rr, httptest.NewRequest(http.MethodGet, "/api/actions", nil))
	var got struct {
		Off []string `json:"off"`
	}
	if json.Unmarshal(rr.Body.Bytes(), &got) != nil || !slices.Equal(got.Off, []string{"waiting_room"}) {
		t.Errorf("actions: %s", rr.Body.String())
	}
}

// A room_event proposal made while the waiting room was on waits while it
// is off: not confirmable, not used up, and confirmed once on again.
func TestRoomEventProposalWaitsWhileOff(t *testing.T) {
	dir := t.TempDir()
	e := setupMCPWith(t, proposeYAML+"policies_dir: "+dir+"/policies\n")
	path := withConfigFile(t, e.env)
	day := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Hour)
	at := func(h int) string { return day.Add(time.Duration(h) * time.Hour).Format(time.RFC3339) }
	_, access, _ := e.signInTicked("carol", "admins", "tempeh:read tempeh:propose", "propose")
	_, sc, isErr := e.callTool(access, "tempeh_propose_room_event", `{"name":"launch","host":"shop.example.com","start":"`+at(0)+`","end":"`+at(2)+`","reason":"x"}`)
	if isErr {
		t.Fatalf("propose: %v", sc)
	}
	id, _ := sc["untrusted"].(map[string]any)["proposal"].(string)

	off, on := false, true
	e.a.Config().Features.WaitingRoom = &off
	pr, _ := e.a.MCP.Proposal(id)
	if v := e.a.proposalView(pr, who{user: "carol", role: RoleAdmin}, e.a.ruleIndex()); v.CanConfirm || v.Why != roomsOffWhy {
		t.Errorf("view while off: %v %q", v.CanConfirm, v.Why)
	}
	if code, page := e.decide(id, "confirm", "carol", "admins", fromPage); code != 409 {
		t.Errorf("confirmed while off: %d %s", code, page)
	}
	fileLacks(t, path, "name: launch")
	if pr, _ = e.a.MCP.Proposal(id); !pr.Open(time.Now()) {
		t.Fatalf("used up while off: %s %q", pr.State, pr.Note)
	}

	e.a.Config().Features.WaitingRoom = &on
	if code, page := e.decide(id, "confirm", "carol", "admins", fromPage); code != 200 {
		t.Fatalf("confirm on again: %d %s", code, page)
	}
	fileHas(t, path, "name: launch")
}

// A room left open on *.domain while the waiting room is off is in the
// way of no attack mode an MCP client starts for a host under it; one a
// person left open on the host itself stays theirs, never taken over.
func TestRoomLeftOpenNoBarToAttack(t *testing.T) {
	e := setupMCPWith(t, proposeYAML)
	var err error
	if e.a.Edge.Bypass, err = state.NewBypasses(""); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(20 * time.Hour)
	_ = e.a.Edge.Bypass.Set(state.Bypass{Host: "*.example.com", Mode: state.ModeWait, Until: until, Reason: "launch", By: "ada"})
	_, access, _ := e.signInTicked("carol", "admins", "tempeh:read tempeh:operate", "operate")
	challenge := `{"host":"shop.example.com","minutes":10,"reason":"bots"}`
	if text, _, isErr := e.callTool(access, "tempeh_challenge_everyone", challenge); !isErr || !strings.Contains(text, "waiting room") {
		t.Fatalf("on: a person's room taken over: %v %s", isErr, text)
	}
	off := false
	e.a.Config().Features.WaitingRoom = &off
	if text, _, isErr := e.callTool(access, "tempeh_challenge_everyone", challenge); isErr {
		t.Fatalf("off: refused: %s", text)
	}
	if b, ok := e.a.Edge.Bypass.Active("shop.example.com"); !ok || b.Mode != state.ModeAttack {
		t.Errorf("in effect: %+v %v", b, ok)
	}

	_ = e.a.Edge.Bypass.Set(state.Bypass{Host: "blog.example.com", Mode: state.ModeWait, Until: until, Reason: "launch", By: "ada"})
	if text, _, isErr := e.callTool(access, "tempeh_challenge_everyone", `{"host":"blog.example.com","minutes":1,"reason":"bots"}`); !isErr || !strings.Contains(text, "waiting room") {
		t.Errorf("off: the host's own room taken over: %v %s", isErr, text)
	}
	if b, ok := e.a.Edge.Bypass.Active("blog.example.com"); !ok || b.Mode != state.ModeWait || b.By != "ada" || !b.Until.Equal(until) {
		t.Errorf("a person's room changed: %+v %v", b, ok)
	}
}

// features.cache false: the admin API neither shows the cache nor purges
// it, and tempeh_purge_cache is neither offered nor callable.
func TestCacheTurnedOffAPI(t *testing.T) {
	e := setupMCPWith(t, mcpYAML+"cache:\n  hosts: [shop.example.com]\n")
	_, access, _ := e.signIn("ada", "ops", "tempeh:read tempeh:operate", true)
	tools := func() string {
		_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		b, _ := json.Marshal(out)
		return string(b)
	}
	if !strings.Contains(tools(), `"tempeh_purge_cache"`) {
		t.Fatal("not offered while on")
	}
	if code := e.call("GET", "/v1/cache", "admin", nil, nil); code != 200 {
		t.Fatalf("on: %d", code)
	}

	off := false
	e.a.Config().Features.Cache = &off
	if l := tools(); strings.Contains(l, `"tempeh_purge_cache"`) || !strings.Contains(l, `"tempeh_ban"`) {
		t.Errorf("tools while off: %s", l)
	}
	_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tempeh_purge_cache","arguments":{"host":"shop.example.com"}}}`)
	if b, _ := json.Marshal(out); !strings.Contains(string(b), "no tool") {
		t.Errorf("called: %s", b)
	}
	if code := e.call("GET", "/v1/cache", "admin", nil, nil); code != 404 {
		t.Errorf("view: %d", code)
	}
	for _, body := range []string{`{"host":"shop.example.com"}`, `{"host":"*"}`, `not json`} {
		if code := e.call("POST", "/v1/cache/purge", "admin", []byte(body), nil); code != 404 {
			t.Errorf("purge %s: %d", body, code)
		}
	}
	if l := e.a.Edge.CachePurges.List(); len(l) != 0 {
		t.Errorf("purged: %+v", l)
	}
	rr := httptest.NewRecorder()
	e.a.actions(rr, httptest.NewRequest(http.MethodGet, "/api/actions", nil))
	var got struct {
		Off []string `json:"off"`
	}
	if json.Unmarshal(rr.Body.Bytes(), &got) != nil || !slices.Equal(got.Off, []string{"cache"}) {
		t.Errorf("actions: %s", rr.Body.String())
	}
}

// features.markdown, agent_search and page_scripts false: the admin API
// and the dashboard's agents block neither show nor change them.
func TestAgentFeaturesTurnedOffAPI(t *testing.T) {
	e := setupMCPWith(t, mcpYAML+"markdown: {hosts: [shop.example.com]}\nagent_search: {hosts: [blog.example.com]}\npage_scripts: {enabled: true}\n")
	f := &e.a.Config().Features
	off := false
	agents := func() (int, AgentsReport) {
		rr := httptest.NewRecorder()
		e.a.listAgents(rr, httptest.NewRequest(http.MethodGet, "/api/agents", nil))
		var rep AgentsReport
		json.Unmarshal(rr.Body.Bytes(), &rep)
		return rr.Code, rep
	}
	turn := func(host, body string) int {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/agents/"+host, strings.NewReader(body))
		r.SetPathValue("host", host)
		e.a.setAgents(rr, r)
		return rr.Code
	}

	f.Markdown = &off
	code, rep := agents()
	if code != 200 {
		t.Fatalf("markdown off: %d", code)
	}
	for _, h := range rep.Hosts {
		if h.Markdown || h.MarkdownBy != "" || h.Host == "shop.example.com" {
			t.Errorf("markdown shown while off: %+v", h)
		}
	}
	if code := turn("shop.example.com", `{"markdown":true}`); code != 404 {
		t.Errorf("markdown switched while off: %d", code)
	}

	f.AgentSearch = &off
	if code, _ := agents(); code != 404 {
		t.Errorf("both off: %d", code)
	}
	if code := turn("blog.example.com", `{"search":false}`); code != 404 {
		t.Errorf("search switched while off: %d", code)
	}
	if code := turn("blog.example.com", `{}`); code != 404 {
		t.Errorf("an empty change while both off: %d", code)
	}
	if code := e.call("GET", "/v1/agent-search", "admin", nil, nil); code != 404 {
		t.Errorf("search status: %d", code)
	}
	if code := e.call("POST", "/v1/agent-search/blog.example.com/crawl", "admin", nil, nil); code != 404 {
		t.Errorf("crawl: %d", code)
	}

	f.PageScripts = &off
	if code := e.call("GET", "/v1/pagescripts", "admin", nil, nil); code != 404 {
		t.Errorf("page scripts: %d", code)
	}
	for _, p := range []string{"/v1/pagescripts/known", "/v1/pagescripts/forget"} {
		if code := e.call("POST", p, "admin", []byte(`{"host":"shop.example.com","kind":"script","origin":"https://cdn.example.net"}`), nil); code != 404 {
			t.Errorf("%s: %d", p, code)
		}
	}
	rr := httptest.NewRecorder()
	e.a.actions(rr, httptest.NewRequest(http.MethodGet, "/api/actions", nil))
	var got struct {
		Off []string `json:"off"`
	}
	if json.Unmarshal(rr.Body.Bytes(), &got) != nil || !slices.Equal(got.Off, []string{"markdown", "agent_search", "page_scripts"}) {
		t.Errorf("actions: %s", rr.Body.String())
	}
}
