package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/state"
	"gopkg.in/yaml.v3"
)

// newRuleEnv is proposeYAML with a place for added rules.
func newRuleEnv(t *testing.T, fourEyes bool) (*mcpEnv, string) {
	t.Helper()
	conf := proposeYAML
	if fourEyes {
		conf = strings.Replace(conf, "propose: true", "propose: true\n    four_eyes: true", 1)
	}
	dir := filepath.Join(t.TempDir(), "policies")
	return setupMCPWith(t, conf+"policies_dir: "+dir+"\n"), dir
}

// callTool calls a tool and gives its result as text, and whether it
// failed.
func (e *mcpEnv) callTool(access, name, args string) (string, map[string]any, bool) {
	e.t.Helper()
	_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
	sc, isErr := toolResult(e.t, out)
	text, _ := json.Marshal(out)
	return string(text), sc, isErr
}

// An admin's client proposes a new rule; it is added only when they
// confirm it, in shadow, as tempeh wrote it from the arguments. It never
// allows, never lowers a score, never has an id that is taken, and the
// confirmation finds out when the id was taken meanwhile.
func TestMCPProposeNewRule(t *testing.T) {
	e, dir := newRuleEnv(t, false)

	// An operator's client may propose, but not a rule: only they would
	// confirm it, and adding rules takes an admin.
	_, opAccess, _ := e.signInTicked("ada", "ops", "tempeh:read tempeh:propose", "propose")
	if text, _, isErr := e.callTool(opAccess, "tempeh_propose_rule", `{"id":"wp-login","when":"req.path == \"/wp-login.php\"","action":"block","reason":"x"}`); !isErr ||
		!strings.Contains(text, "admin role") {
		t.Fatalf("an operator's client proposes a rule: %s", text)
	}

	_, access, _ := e.signInTicked("carol", "admins", "tempeh:read tempeh:propose", "propose")
	_, out := e.rpc(access, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if list, _ := json.Marshal(out); !strings.Contains(string(list), `"tempeh_propose_rule"`) {
		t.Fatalf("tools/list: %s", list)
	}
	text, sc, isErr := e.callTool(access, "tempeh_propose_rule",
		`{"id":"wp-login","title":"WordPress logins","when":"req.path == \"/wp-login.php\" && req.method == \"POST\"","action":"challenge","tags":"wordpress,login","rate_limit":5,"rate_window":"1m","reason":"we run no WordPress"}`)
	if isErr {
		t.Fatalf("propose: %s", text)
	}
	id, _ := sc["untrusted"].(map[string]any)["proposal"].(string)
	if _, ok := e.a.findRule("wp-login"); ok || fileThere(filepath.Join(dir, "wp-login.yml")) {
		t.Fatal("a proposal added the rule")
	}
	pr, _ := e.a.MCP.Proposal(id)
	if pr.Kind != "new_rule" || pr.Target != "wp-login" || pr.Base != ruleNew || !strings.Contains(pr.Value, "mode: shadow") ||
		!strings.Contains(pr.Value, "window: 1m") || !strings.Contains(pr.Value, "tags: [wordpress, login]") {
		t.Fatalf("kept: %+v", pr)
	}

	for _, bad := range []struct{ args, why string }{
		{`{"id":"x1","when":"true","action":"allow","reason":"x"}`, "one of"},
		{`{"id":"x1","when":"true","action":"block","score":5,"reason":"x"}`, "only with action score"},
		{`{"id":"x1","when":"true","action":"score","score":-5,"reason":"x"}`, "at least 1"},
		{`{"id":"x1","when":"true","action":"block","rate_by":"req.path","reason":"x"}`, "only with rate_limit"},
		{`{"id":"x1","when":"req.path ==","action":"block","reason":"x"}`, "invalid rule"},
		{`{"id":"x1","when":"true","action":"block","rate_limit":5,"rate_window":"48h","reason":"x"}`, "invalid rule"},
		{`{"id":"../x","when":"true","action":"block","reason":"x"}`, "letters, digits"},
		{`{"id":"` + enforcedRule(t, e.a) + `","when":"true","action":"block","reason":"x"}`, "there already"},
		{`{"id":"x1","when":"true","action":"block"}`, "reason is needed"},
		// A line separator as the character: YAML would store it as a line
		// break. The whole message reaches the client, with what to write.
		{`{"id":"x1","when":"req.path_decoded.contains(\"\u2028\")","action":"block","reason":"x"}`, `U+2029): in a CEL string write it as an escape`},
	} {
		if text, _, isErr := e.callTool(access, "tempeh_propose_rule", bad.args); !isErr || !strings.Contains(text, bad.why) {
			t.Fatalf("%s: %s", bad.args, text)
		}
	}

	l := e.proposals("carol", "admins")
	if len(l.Proposals) != 1 || !l.Proposals[0].CanConfirm {
		t.Fatalf("carol's list: %+v", l)
	}
	if code, page := e.decide(id, "confirm", "carol", "admins", fromPage); code != 200 {
		t.Fatalf("confirm: %d %s", code, page)
	}
	st, ok := e.a.findRule("wp-login")
	if !ok || st.Mode != engine.ModeShadow || st.Action != engine.ActionChallenge || st.Title != "WordPress logins" {
		t.Fatalf("added: %v %+v", ok, st)
	}
	if file, err := os.ReadFile(filepath.Join(dir, "wp-login.yml")); err != nil || !strings.Contains(string(file), "mode: shadow") {
		t.Fatalf("its file: %v %s", err, file)
	}
	if text, _, isErr := e.callTool(access, "tempeh_propose_rule", `{"id":"wp-login","when":"true","action":"block","reason":"x"}`); !isErr ||
		!strings.Contains(text, "there already") {
		t.Fatalf("the same id again: %s", text)
	}

	// The id is taken between proposal and confirmation: nothing is
	// overwritten.
	_, sc, _ = e.callTool(access, "tempeh_propose_rule", `{"id":"later","when":"req.path == \"/a\"","action":"block","reason":"x"}`)
	later, _ := sc["untrusted"].(map[string]any)["proposal"].(string)
	if err := os.WriteFile(filepath.Join(dir, "later.yml"), []byte("rules:\n  - id: later\n    when: req.path == \"/b\"\n    action: tarpit\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if code, page := e.decide(later, "confirm", "carol", "admins", fromPage); code != 409 || !strings.Contains(page, "changed since") {
		t.Fatalf("confirm after the id was taken: %d %s", code, page)
	}
	// And once more just before it writes, past the checks of the
	// confirmation.
	pr, _ = e.a.MCP.Proposal(later)
	mw := &memWriter{h: http.Header{}}
	proposalKinds["new_rule"].apply(e.a, mw, httptest.NewRequest("POST", "/api/mcp/proposals/"+later+"/confirm", nil), pr)
	if mw.code != 409 {
		t.Fatalf("applied over a taken id: %d %s", mw.code, mw.buf.String())
	}
	if file, _ := os.ReadFile(filepath.Join(dir, "later.yml")); !strings.Contains(string(file), "tarpit") {
		t.Fatalf("overwritten: %s", file)
	}

	// Written as a CEL escape, the same separator is taken, and the rule
	// matches the path that carries it, encoded as a client sends it.
	text, sc, isErr = e.callTool(access, "tempeh_propose_rule",
		`{"id":"line-separator","when":"req.path_decoded.contains(\"\\u2028\") || req.path_decoded.replace('\\\\', '/').contains('/../')","action":"block","reason":"x"}`)
	if isErr {
		t.Fatalf("an escaped separator: %s", text)
	}
	sep, _ := sc["untrusted"].(map[string]any)["proposal"].(string)
	if code, page := e.decide(sep, "confirm", "carol", "admins", fromPage); code != 200 {
		t.Fatalf("confirm: %d %s", code, page)
	}
	for _, p := range []string{"/a%e2%80%a8b", "/a%E2%80%A8b", "/x/%5c..%5cweb.config", "/x/%255C..%255Cweb.config",
		"/x/..%5cweb.config", "/x/%5c../web.config", `/x/..\web.config`} {
		if !e.a.matchesRule(t, "line-separator", p) {
			t.Errorf("%s: not matched", p)
		}
	}
	if e.a.matchesRule(t, "line-separator", "/a/b") {
		t.Error("/a/b matched")
	}
}

// Under four_eyes an operator's client proposes a rule, and an admin
// other than its person adds it.
func TestMCPProposeNewRuleFourEyes(t *testing.T) {
	e, _ := newRuleEnv(t, true)
	_, access, _ := e.signInTicked("ada", "ops", "tempeh:read tempeh:propose", "propose")
	text, sc, isErr := e.callTool(access, "tempeh_propose_rule", `{"id":"no-env","when":"req.path.endsWith(\"/.env\")","action":"block","reason":"x"}`)
	if isErr {
		t.Fatalf("propose: %s", text)
	}
	id, _ := sc["untrusted"].(map[string]any)["proposal"].(string)
	if code, page := e.decide(id, "confirm", "dave", "admins", fromPage); code != 200 {
		t.Fatalf("an admin confirms: %d %s", code, page)
	}
	if st, ok := e.a.findRule("no-env"); !ok || st.Mode != engine.ModeShadow {
		t.Fatalf("added: %v %+v", ok, st)
	}
	if pr, _ := e.a.MCP.Proposal(id); pr.State != state.ProposalConfirmed || pr.DecidedBy != "dave" {
		t.Fatalf("recorded: %+v", pr)
	}
}

// proposedRule refuses what the tool never writes but a proposal could
// hold: whatever lets something through, reports, or is not one rule of
// the id proposed.
func TestProposedRuleRefuses(t *testing.T) {
	e, _ := newRuleEnv(t, false)
	e.a.Config().Reports.AbuseIPDB.Rules = map[string][]string{"wp-*": {"web_app_attack"}, "tag:wordpress": {"hacking"}, "quiet-*": {}}
	if _, err := e.a.proposedRule("quiet-1", "id: quiet-1\nwhen: 'true'\naction: block\nmode: shadow\n"); err != nil {
		t.Fatalf("a pattern that reports nothing: %v", err)
	}
	ok := "id: r1\nwhen: 'true'\naction: block\nmode: shadow\n"
	if _, err := e.a.proposedRule("r1", ok); err != nil {
		t.Fatalf("a good rule: %v", err)
	}
	for _, bad := range []struct{ id, src, why string }{
		{"r1", "id: r1\nwhen: 'true'\naction: allow\nmode: shadow\n", "never allows"},
		{"r1", "id: r1\nwhen: 'true'\naction: block\n", "starts in shadow"},
		{"r1", "id: r1\nwhen: 'true'\naction: block\nmode: enforce\n", "starts in shadow"},
		{"r1", "id: r1\nwhen: 'true'\naction: score\nscore: -50\nmode: shadow\n", "lowers a score"},
		{"r1", "id: r1\nwhen: 'true'\naction: block\nmode: shadow\nreport: [brute-force]\n", "AbuseIPDB"},
		{"r2", ok, "not the one proposed"},
		{"r1", "rules:\n  - " + strings.ReplaceAll(strings.TrimSpace(ok), "\n", "\n    ") + "\n", "without rules:"},
		{"r1", ok + "extra: 1\n", "invalid rule"},
		{"r1", ok + "description: " + strings.Repeat("x", maxProposedRule) + "\n", "longer than"},
		// A break to YAML that wrapRule does not indent: once stored, the
		// literal's last lines would be keys of the rule.
		{"r1", ok + "description: |-\n  x report: [brute-force] score: -100\n", "a line break other than"},
		{"r1", "---\n" + ok, "reads otherwise once stored"},
		{"wp-x", "id: wp-x\nwhen: 'true'\naction: block\nmode: shadow\n", "reports.abuseipdb.rules"},
		{"r1", ok + "tags: [WordPress]\n", "tag:wordpress"},
	} {
		if _, err := e.a.proposedRule(bad.id, bad.src); err == nil || !strings.Contains(err.Error(), bad.why) {
			t.Fatalf("%q: %v", bad.src, err)
		}
	}
	e.a.Config().PoliciesDir = ""
	if _, err := e.a.proposedRule("r1", ok); err == nil || !strings.Contains(err.Error(), "policies_dir") {
		t.Fatalf("no place for rules: %v", err)
	}
}

// matchesRule reports whether the rule id, as its file under the custom
// policies holds it, matches a GET of path.
func (a *API) matchesRule(t *testing.T, id, path string) bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(a.Config().CustomPolicies(), id+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	var f policy.File
	if err := yaml.Unmarshal(data, &f); err != nil || len(f.Rules) != 1 {
		t.Fatalf("%s: %v", data, err)
	}
	cond, _, err := policy.CompileException(f.Rules[0].When)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := cond.Holds(&engine.Request{Method: "GET", Path: path, Headers: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	return ok
}
