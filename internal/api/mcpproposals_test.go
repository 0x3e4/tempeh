package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/state"
)

const proposeYAML = `dashboard:
  listen: 127.0.0.1:0
  hosts: [dash.example.com]
  actions: true
  user_header: X-User
  groups_header: X-Groups
  roles: {admin: [admins], operator: [ops], viewer: [staff]}
  mcp:
    listen: 127.0.0.1:0
    url: https://mcp.example.com/mcp
    write: true
    propose: true
    registration: true
`

// fromPage is what the dashboard's own pages send with a change.
var fromPage = http.Header{"Tempeh-Action": {"1"}, "Origin": {"https://dash.example.com"}, "Sec-Fetch-Site": {"same-origin"}}

// enforcedRule is a loaded rule in enforce mode, to propose another for.
func enforcedRule(t *testing.T, a *API) string {
	t.Helper()
	for _, st := range a.Edge.Engine.Rules().Stats() {
		if st.Mode == engine.ModeEnforce {
			return st.ID
		}
	}
	t.Fatal("no rule in enforce mode")
	return ""
}

func (e *mcpEnv) proposals(user, groups string) MCPProposals {
	e.t.Helper()
	resp, page := e.browse("GET", "/api/mcp/proposals", user, groups, nil, nil)
	var out MCPProposals
	if resp.StatusCode != 200 || json.Unmarshal([]byte(page), &out) != nil {
		e.t.Fatalf("proposals: %d %s", resp.StatusCode, page)
	}
	return out
}

func (e *mcpEnv) decide(id, how, user, groups string, header http.Header) (int, string) {
	e.t.Helper()
	resp, page := e.browse("POST", "/api/mcp/proposals/"+id+"/"+how, user, groups, nil, header)
	return resp.StatusCode, page
}

// A client allowed to propose proposes a rule's mode; nothing changes
// until the person who allowed it confirms it on the dashboard, and then
// it changes as they would have changed it. Nobody else confirms it, a
// stale or second confirmation does nothing, and a rejection changes
// nothing.
func TestMCPProposals(t *testing.T) {
	e := setupMCPWith(t, proposeYAML)
	rule := enforcedRule(t, e.a)

	// The consent page offers it to an operator, never to a viewer.
	q := authorizeQuery(e.register("https://client.example.org/cb"), "https://client.example.org/cb", "tempeh:read tempeh:propose")
	if _, page := e.browse("GET", "/oauth/authorize?"+q.Encode(), "ada", "ops", nil, nil); !strings.Contains(page, `name="propose"`) {
		t.Fatalf("an operator's consent: %s", page)
	}
	if _, page := e.browse("GET", "/oauth/authorize?"+q.Encode(), "vera", "staff", nil, nil); strings.Contains(page, `name="propose"`) ||
		!strings.Contains(page, "It also asked to propose changes") {
		t.Fatalf("a viewer's consent: %s", page)
	}

	_, access, _ := e.signInTicked("ada", "ops", "tempeh:read tempeh:propose", "propose")
	call := func(access, name, args string) (map[string]any, bool) {
		t.Helper()
		_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
		return toolResult(t, out)
	}
	_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	list, _ := json.Marshal(out)
	if !strings.Contains(string(list), `"tempeh_propose_rule_mode"`) || !strings.Contains(string(list), `"tempeh_proposals"`) ||
		strings.Contains(string(list), `"tempeh_ban"`) {
		t.Fatalf("tools/list: %s", list)
	}

	// A grant without the scope is asked to step up.
	_, readOnly, _ := e.signIn("ada", "ops", "tempeh:read tempeh:propose", false)
	resp, data := e.do("POST", "/mcp", http.Header{"Authorization": {"Bearer " + readOnly}, "Content-Type": {"application/json"}},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tempeh_propose_rule_mode","arguments":{"rule":"`+rule+`","mode":"shadow","reason":"x"}}}`)
	if resp.StatusCode != 403 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "tempeh:propose") {
		t.Fatalf("without the scope: %d %s", resp.StatusCode, data)
	}

	sc, isErr := call(access, "tempeh_propose_rule_mode", `{"rule":"`+rule+`","mode":"shadow","reason":"it blocks our monitoring"}`)
	u, _ := sc["untrusted"].(map[string]any)
	id, _ := u["proposal"].(string)
	if isErr || id == "" || u["confirm_at"] != "https://dash.example.com/?page=settings&sec=mcp" {
		t.Fatalf("propose: %v", sc)
	}
	if st, _ := e.a.findRule(rule); st.Mode != engine.ModeEnforce {
		t.Fatal("a proposal changed the rule")
	}
	if sc, _ := call(access, "tempeh_propose_rule_mode", `{"rule":"`+rule+`","mode":"shadow","reason":"again"}`); sc["untrusted"].(map[string]any)["proposal"] != id {
		t.Fatalf("the same proposal again: %v", sc)
	}
	for _, bad := range []string{
		`{"rule":"` + rule + `","mode":"enforce","reason":"x"}`, // what it is already
		`{"rule":"no-such-rule","mode":"off","reason":"x"}`,     // no such rule
		`{"rule":"` + rule + `","mode":"allow","reason":"x"}`,   // not a mode
		`{"rule":"` + rule + `","mode":"off"}`,                  // no reason
	} {
		if sc, isErr := call(access, "tempeh_propose_rule_mode", bad); !isErr {
			t.Fatalf("%s passed: %v", bad, sc)
		}
	}

	// Who sees it, and who may decide it.
	mine := e.proposals("ada", "ops")
	if len(mine.Proposals) != 1 || !mine.Proposals[0].CanConfirm || !mine.Proposals[0].CanReject || mine.Proposals[0].Reason != "it blocks our monitoring" ||
		mine.Proposals[0].Rule == nil || mine.Proposals[0].Rule.Mode != "enforce" {
		t.Fatalf("ada's list: %+v", mine)
	}
	if other := e.proposals("bob", "ops"); len(other.Proposals) != 0 {
		t.Fatalf("another operator sees it: %+v", other)
	}
	adm := e.proposals("carol", "admins")
	if len(adm.Proposals) != 1 || adm.Proposals[0].CanConfirm || !adm.Proposals[0].CanReject {
		t.Fatalf("an admin's list: %+v", adm)
	}
	if code, page := e.decide(id, "confirm", "bob", "ops", fromPage); code != 404 {
		t.Fatalf("another operator confirms: %d %s", code, page)
	}
	if code, page := e.decide(id, "confirm", "carol", "admins", fromPage); code != 409 {
		t.Fatalf("an admin confirms another's without four_eyes: %d %s", code, page)
	}
	if code, page := e.decide(id, "confirm", "ada", "ops", nil); code != 403 {
		t.Fatalf("not from a page: %d %s", code, page)
	}
	if code, page := e.decide(id, "confirm", "ada", "ops", http.Header{"Tempeh-Action": {"1"}, "Origin": {"https://evil.example"}}); code != 403 {
		t.Fatalf("from another site: %d %s", code, page)
	}
	if st, _ := e.a.findRule(rule); st.Mode != engine.ModeEnforce {
		t.Fatal("a refused confirmation changed the rule")
	}

	// Confirmed by ada: made, once.
	if code, page := e.decide(id, "confirm", "ada", "ops", fromPage); code != 200 || stateOf(page) != state.ProposalConfirmed {
		t.Fatalf("confirm: %d %s", code, page)
	}
	if st, _ := e.a.findRule(rule); st.Mode != engine.ModeShadow {
		t.Fatalf("not made: %s", st.Mode)
	}
	if code, _ := e.decide(id, "confirm", "ada", "ops", fromPage); code != 409 {
		t.Fatalf("confirmed twice: %d", code)
	}
	if code, _ := e.decide(id, "reject", "ada", "ops", fromPage); code != 409 {
		t.Fatalf("rejected after it was made: %d", code)
	}
	sc, _ = call(access, "tempeh_proposals", `{}`)
	if b, _ := json.Marshal(sc); !strings.Contains(string(b), `"state":"confirmed"`) || strings.Contains(string(b), "decided_by") {
		t.Fatalf("the client asks what became of it: %s", b)
	}

	// Stale: the rule changed since it was proposed.
	sc, _ = call(access, "tempeh_propose_rule_mode", `{"rule":"`+rule+`","mode":"off","reason":"x"}`)
	stale := sc["untrusted"].(map[string]any)["proposal"].(string)
	if err := e.a.Modes.Set(rule, engine.ModeEnforce); err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.Reload(); err != nil {
		t.Fatal(err)
	}
	if code, page := e.decide(stale, "confirm", "ada", "ops", fromPage); code != 409 || !strings.Contains(page, "changed since") {
		t.Fatalf("a stale proposal: %d %s", code, page)
	}
	if st, _ := e.a.findRule(rule); st.Mode != engine.ModeEnforce {
		t.Fatal("a stale proposal was made")
	}

	// Rejected: nothing changes, and it stays rejected.
	if code, page := e.decide(stale, "reject", "bob", "ops", fromPage); code != 404 {
		t.Fatalf("another operator rejects: %d %s", code, page)
	}
	if code, page := e.decide(stale, "reject", "ada", "ops", nil); code != 403 {
		t.Fatalf("a rejection not from a page: %d %s", code, page)
	}
	if code, page := e.decide(stale, "reject", "ada", "ops", fromPage); code != 200 || stateOf(page) != state.ProposalRejected {
		t.Fatalf("reject: %d %s", code, page)
	}
	if code, _ := e.decide(stale, "confirm", "ada", "ops", fromPage); code != 409 {
		t.Fatalf("confirmed after it was rejected: %d", code)
	}

	// The client taken back: what it proposed is never made.
	sc, _ = call(access, "tempeh_propose_rule_mode", `{"rule":"`+rule+`","mode":"off","reason":"x"}`)
	orphan := sc["untrusted"].(map[string]any)["proposal"].(string)
	pr, _ := e.a.MCP.Proposal(orphan)
	if _, err := e.a.MCP.End(pr.Grant); err != nil {
		t.Fatal(err)
	}
	if code, page := e.decide(orphan, "confirm", "ada", "ops", fromPage); code != 409 || !strings.Contains(page, "taken back") {
		t.Fatalf("the client was taken back: %d %s", code, page)
	}

	// dashboard.mcp.propose off: neither offered nor kept.
	_, access2, _ := e.signInTicked("ada", "ops", "tempeh:read tempeh:propose", "propose")
	c := *e.a.Config()
	c.Dashboard.MCP.Propose = false
	e.cfg.Store(&c)
	_, out = e.rpc(access2, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if l, _ := json.Marshal(out); strings.Contains(string(l), "tempeh_propose") {
		t.Fatalf("offered with propose off: %s", l)
	}
	resp, _ = e.do("POST", "/mcp", http.Header{"Authorization": {"Bearer " + access2}, "Content-Type": {"application/json"}},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tempeh_propose_rule_mode","arguments":{"rule":"`+rule+`","mode":"off","reason":"x"}}}`)
	if resp.StatusCode != 403 {
		t.Fatalf("proposed with propose off: %d", resp.StatusCode)
	}
}

// With four_eyes, an admin other than whoever allowed the client confirms:
// never they themselves, never another operator.
func TestMCPProposalsFourEyes(t *testing.T) {
	e := setupMCPWith(t, strings.Replace(proposeYAML, "propose: true", "propose: true\n    four_eyes: true", 1))
	rule := enforcedRule(t, e.a)
	_, access, _ := e.signInTicked("carol", "admins", "tempeh:read tempeh:propose", "propose")
	_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"tempeh_propose_rule_mode","arguments":{"rule":"`+rule+`","mode":"shadow","reason":"x"}}}`)
	sc, isErr := toolResult(t, out)
	if isErr {
		t.Fatalf("propose: %v", sc)
	}
	u := sc["untrusted"].(map[string]any)
	id := u["proposal"].(string)
	if !strings.Contains(u["next"].(string), "an admin other than carol") {
		t.Fatalf("who confirms: %v", u["next"])
	}
	if code, page := e.decide(id, "confirm", "carol", "admins", fromPage); code != 409 || !strings.Contains(page, "another admin") {
		t.Fatalf("the proposer's own person confirms: %d %s", code, page)
	}
	if code, _ := e.decide(id, "confirm", "bob", "ops", fromPage); code != 404 {
		t.Fatalf("an operator confirms: %d", code)
	}
	if l := e.proposals("dave", "admins"); len(l.Proposals) != 1 || !l.Proposals[0].CanConfirm || !l.FourEyes {
		t.Fatalf("another admin's list: %+v", l)
	}
	if code, page := e.decide(id, "confirm", "dave", "admins", fromPage); code != 200 {
		t.Fatalf("another admin confirms: %d %s", code, page)
	}
	if st, _ := e.a.findRule(rule); st.Mode != engine.ModeShadow {
		t.Fatal("not made")
	}
	pr, _ := e.a.MCP.Proposal(id)
	if pr.State != state.ProposalConfirmed || pr.DecidedBy != "dave" || pr.User != "carol" {
		t.Fatalf("recorded: %+v", pr)
	}

	// A grant from before tempeh kept its owner stably: under four_eyes,
	// what it proposed is never confirmed by name alone.
	legacy, _, err := e.a.MCP.Propose(state.MCPProposal{Grant: pr.Grant, User: "carol", Client: pr.Client,
		Kind: "rule_mode", Target: rule, Value: "off", Base: "shadow"})
	if err != nil {
		t.Fatal(err)
	}
	if code, page := e.decide(legacy.ID, "confirm", "dave", "admins", fromPage); code != 409 || !strings.Contains(page, "allowed again") {
		t.Fatalf("a proposal without its owner: %d %s", code, page)
	}

	// The person who allowed the client loses the role: what it proposed
	// is not made, whoever confirms it.
	_, out = e.rpc(access, nil, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"tempeh_propose_rule_mode","arguments":{"rule":"`+rule+`","mode":"enforce","reason":"x"}}}`)
	sc, _ = toolResult(t, out)
	later := sc["untrusted"].(map[string]any)["proposal"].(string)
	c := *e.a.Config()
	c.Dashboard.Roles = config.Roles{Admin: []string{"dave"}, Operator: []string{"ops"}}
	e.cfg.Store(&c)
	if code, page := e.decide(later, "confirm", "dave", "admins", fromPage); code != 409 || !strings.Contains(page, "no longer propose") {
		t.Fatalf("the proposer lost the role: %d %s", code, page)
	}
	if st, _ := e.a.findRule(rule); st.Mode != engine.ModeShadow {
		t.Fatal("made after the proposer lost the role")
	}
}

// The admin API lists and rejects proposals, and never confirms them.
func TestMCPProposalsAdminAPI(t *testing.T) {
	e := setupMCPWith(t, proposeYAML)
	rule := enforcedRule(t, e.a)
	_, access, _ := e.signInTicked("ada", "ops", "tempeh:read tempeh:propose", "propose")
	_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"tempeh_propose_rule_mode","arguments":{"rule":"`+rule+`","mode":"off","reason":"x"}}}`)
	sc, _ := toolResult(t, out)
	id := sc["untrusted"].(map[string]any)["proposal"].(string)

	if code := e.call("GET", "/v1/mcp/proposals", "reader", nil, nil); code != 403 {
		t.Fatalf("a reader lists: %d", code)
	}
	var l MCPProposals
	if code := e.call("GET", "/v1/mcp/proposals", "admin", nil, &l); code != 200 || len(l.Proposals) != 1 || l.Proposals[0].ID != id {
		t.Fatalf("list: %d %+v", code, l)
	}
	if code := e.call("POST", "/v1/mcp/proposals/"+id+"/confirm", "admin", nil, nil); code != 404 && code != 405 {
		t.Fatalf("confirmed through the API: %d", code)
	}
	var v MCPProposalView
	if code := e.call("POST", "/v1/mcp/proposals/"+id+"/reject", "admin", nil, &v); code != 200 || v.State != state.ProposalRejected || !strings.HasPrefix(v.DecidedBy, "token") {
		t.Fatalf("reject: %d %+v", code, v)
	}
	if st, _ := e.a.findRule(rule); st.Mode != engine.ModeEnforce {
		t.Fatal("a rejection changed the rule")
	}
}

// stateOf is the state of the proposal a confirmation or rejection answers.
func stateOf(page string) string {
	var v MCPProposalView
	_ = json.Unmarshal([]byte(page), &v)
	return v.State
}
