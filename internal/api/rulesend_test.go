package api

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

func TestSendARuleToTheHub(t *testing.T) {
	e, _, _ := hubEnv(t)
	c := dashboardActions(t, e)
	f := &fakeSourcer{t: t, a: e.a, seq: 1, yaml: "rules: []\n"}
	e.a.RuleSources = f
	call := func(want int, method, p, body string, out any) string {
		t.Helper()
		code, b := c.do(method, p, body, nil)
		if code != want {
			t.Fatalf("%s %s: %d %s", method, p, code, b)
		}
		if out != nil {
			if err := json.Unmarshal([]byte(b), out); err != nil {
				t.Fatal(err)
			}
		}
		return b
	}
	token := "tempehnode_01234567_" + strings.Repeat("a", 43)
	join := rulesource.Join{Name: "home", URL: "https://rules.example.edu" + rulesource.HubPath, Key: hubKeyText, Token: token}.Code()
	b, _ := json.Marshal(map[string]string{"join": join})
	call(200, "POST", "/api/rule-sources", string(b), nil)
	call(200, "POST", "/api/rule-sources", `{"name":"plain","url":"https://example.info/release.json","key":"`+hubKeyText+`"}`, nil)
	if err := e.a.Edge.Hosts.Add(state.HostEntry{Name: "added.example.net"}); err != nil {
		t.Fatal(err)
	}
	add := func(id, when, more string) {
		t.Helper()
		call(201, "POST", "/api/policies", "# "+more+"\nid: "+id+"\ntitle: Rule "+id+"\nwhen: '"+when+"'\naction: block\n", nil)
	}
	add("fine", `req.path == "/fine" && req.host != "evil.example.org"`, "note")
	call(201, "POST", "/api/policies", "id: comment\n# seen on added.example.net\nwhen: 'true'\naction: block\n", nil)
	call(201, "POST", "/api/policies", `{id: escaped, title: "\x61dded.ex\x61mple.net", when: 'true', action: block}`, nil)
	add("tokened", `req.path == "`+token+`"`, "x")

	var rep RuleSources
	call(200, "GET", "/api/rule-sources", "", &rep)
	if !slices.Contains(rep.Sendable, "fine") || !slices.Contains(rep.Sendable, "cart") || len(rep.Sources) != 2 || !rep.Sources[0].Hub || rep.Sources[1].Hub {
		t.Errorf("what can be sent, and where: %+v", rep)
	}
	var p RuleSendPreview
	call(200, "GET", "/api/rule-sources/home/send/fine", "", &p)
	want := "# note\nid: fine\ntitle: Rule fine\nwhen: 'req.path == \"/fine\" && req.host != \"evil.example.org\"'\naction: block\n"
	if len(p.Own) != 0 || p.Why != "" || p.URL != "https://rules.example.edu"+rulesource.InboxPath || !slices.Equal(p.Named, []string{"evil.example.org"}) || !strings.Contains(want, p.YAML) {
		t.Errorf("the preview: %+v", p)
	}
	at := "/api/rule-sources/home/send/"
	send := func(want int, id, hash, note string) string {
		t.Helper()
		b, _ := json.Marshal(RuleSend{Hash: hash, Note: note})
		return call(want, "POST", at+id, string(b), nil)
	}
	send(409, "fine", "another", "")
	send(409, "fine", p.Hash, "see shop at added.example.net")
	send(400, "fine", p.Hash, strings.Repeat("x", rulesource.MaxNote+1))
	send(400, "fine", p.Hash, "a\u202eb")
	for id, own := range map[string]string{"tokened": "a secret", "comment": "added.example.net", "escaped": "added.example.net"} {
		var q RuleSendPreview
		call(200, "GET", at+id, "", &q)
		if !slices.Contains(q.Own, own) {
			t.Errorf("%s: %+v", id, q)
		}
		if b := send(409, id, q.Hash, ""); strings.Contains(b, token) {
			t.Errorf("the refusal has the token: %s", b)
		}
	}
	call(404, "GET", at+"sqli-union", "", nil)
	call(404, "GET", "/api/rule-sources/nobody/send/fine", "", nil)
	call(409, "GET", "/api/rule-sources/plain/send/fine", "", nil)
	if len(f.sent) != 0 {
		t.Fatalf("sent: %+v", f.sent)
	}
	send(200, "fine", p.Hash, " hello ")
	if len(f.sent) != 1 || f.sent[0].Rule != p.YAML || f.sent[0].Note != "hello" {
		t.Errorf("sent is not what was shown: %+v", f.sent)
	}
	call(200, "GET", "/api/rule-sources", "", &rep)
	if s := rep.Sources[0].Sent; len(s) != 1 || s[0].Rule != "fine" || s[0].State != rulesource.Waiting || s[0].By != "bob" {
		t.Errorf("listed: %+v", s)
	}
	f.sendErr = errors.New("the hub does not answer")
	if b := send(502, "fine", p.Hash, ""); !strings.Contains(b, "does not answer") {
		t.Error(b)
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "audit.jsonl")); !strings.Contains(string(b), p.Hash) || strings.Contains(string(b), token) {
		t.Error("the audit log does not say what was sent, or has the token")
	}
	if code := e.call("POST", "/v1/rule-sources/home/send/fine", "reader", []byte(`{}`), nil); code != 401 && code != 403 {
		t.Errorf("sent with the read token: %d", code)
	}
}

// A rule as a file for the community: shown, checked, and sent nowhere.
func TestContributeARule(t *testing.T) {
	e, _, _ := hubEnv(t)
	c := dashboardActions(t, e)
	call := func(want int, method, p, body string, out any) string {
		t.Helper()
		code, b := c.do(method, p, body, nil)
		if code != want {
			t.Fatalf("%s %s: %d %s", method, p, code, b)
		}
		if out != nil {
			if err := json.Unmarshal([]byte(b), out); err != nil {
				t.Fatal(err)
			}
		}
		return b
	}
	if err := e.a.Edge.Hosts.Add(state.HostEntry{Name: "added.example.net"}); err != nil {
		t.Fatal(err)
	}
	for _, y := range []string{
		"id: fine\ntitle: Requests for a fine page\nwhen: 'req.path == \"/fine\"'\naction: block\n",
		"id: mine\ntitle: Requests for added.example.net\nwhen: 'req.path == \"/mine\"'\naction: block\n",
		"id: lets-in\ntitle: Lets a page through\nwhen: 'req.path == \"/in\"'\naction: allow\n",
		"# Seen at intern.example.org.\nid: told\ntitle: Requests for another page\nwhen: 'req.path == \"/told\"'\naction: block\n",
		"id: short\ntitle: Log4j\nwhen: 'req.path == \"/short\"'\naction: block\n",
	} {
		call(201, "POST", "/api/policies", y, nil)
	}
	var rep RuleSources
	call(200, "GET", "/api/rule-sources", "", &rep)
	if !slices.Contains(rep.Sendable, "fine") {
		t.Errorf("without a hub: %q", rep.Sendable)
	}
	var p RuleContribution
	call(200, "GET", "/api/rules/fine/contribution", "", &p)
	if p.File != "fine.yaml" || !strings.HasPrefix(p.YAML, "# Requests for a fine page\n\nrules:\n  - id: fine\n") ||
		!strings.HasPrefix(p.URL, "https://github.com/0x3e4/tempeh/new/main/rules/community?filename=fine.yaml&value=") || len(p.Own) > 0 || p.Why != "" {
		t.Errorf("%+v", p)
	}
	p = RuleContribution{}
	call(200, "GET", "/api/rules/mine/contribution", "", &p)
	if p.URL != "" || !slices.Contains(p.Own, "added.example.net") {
		t.Errorf("it names a site of this tempeh: %+v", p)
	}
	p = RuleContribution{}
	call(200, "GET", "/api/rules/lets-in/contribution", "", &p)
	if p.URL != "" || !strings.HasPrefix(p.Why, "lets-in: it lets requests through") {
		t.Errorf("it lets requests through: %+v", p)
	}
	p = RuleContribution{}
	call(200, "GET", "/api/rules/told/contribution", "", &p)
	if p.URL == "" || !slices.Equal(p.Named, []string{"intern.example.org"}) {
		t.Errorf("a comment names a host: %+v", p)
	}
	p = RuleContribution{}
	call(200, "GET", "/api/rules/short/contribution", "", &p)
	if p.URL != "" || !strings.Contains(p.Why, "description") {
		t.Errorf("it does not say what it finds: %+v", p)
	}
	call(404, "GET", "/api/rules/nobody/contribution", "", nil)
}

// The community's rules are taken as anyone else's, and never in full.
func TestSubscribeToTheCommunity(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	b, _ := os.ReadFile(path)
	os.WriteFile(path, append(b, []byte("rule_sources: {dir: "+filepath.ToSlash(filepath.Join(e.dir, "sources"))+"}\n")...), 0o644)
	if _, err := e.a.Reload(); err != nil {
		t.Fatal(err)
	}
	c := dashboardActions(t, e)
	e.a.RuleSources = &fakeSourcer{t: t, a: e.a, seq: 1, yaml: "rules: []\n"}
	do := func(want int, method, p, body string) {
		t.Helper()
		if code, b := c.do(method, p, body, nil); code != want {
			t.Fatalf("%s %s %s: %d %s", method, p, body, code, b)
		}
	}
	do(400, "POST", "/api/rule-sources", `{"preset":"community","trust":"full"}`)
	do(200, "POST", "/api/rule-sources", `{"preset":"community"}`)
	fileHas(t, path, "preset: community")
	do(400, "PUT", "/api/rule-sources/community", `{"trust":"full"}`)
	do(200, "PUT", "/api/rule-sources/community", `{"packs":["shop"],"trust":"review"}`)
	fileHas(t, path, "- shop")
	fileLacks(t, path, "trust:")
	do(200, "DELETE", "/api/rule-sources/community", "")
	fileLacks(t, path, "community")
}

func TestTheHubsInbox(t *testing.T) {
	e, f, path := hubEnv(t)
	c := dashboardActions(t, e)
	call := func(want int, method, p, body string, out any) string {
		t.Helper()
		code, b := c.do(method, p, body, nil)
		if code != want {
			t.Fatalf("%s %s: %d %s", method, p, code, b)
		}
		if out != nil {
			if err := json.Unmarshal([]byte(b), out); err != nil {
				t.Fatal(err)
			}
		}
		return b
	}
	var v RuleHubView
	call(200, "PUT", "/api/rule-hub", `{"host":"rules.example.com","inbox":true}`, &v)
	fileHas(t, path, "inbox: true")
	if !v.Inbox || v.Waiting == nil {
		t.Errorf("on: %+v", v)
	}
	n, _, err := f.nodes.Add("office", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	put := func(node, id, yaml string) state.HubProposal {
		t.Helper()
		p, _, err := f.inbox.Put(state.HubProposal{Node: node, Name: "x", Rule: id, YAML: yaml, Hash: rulesource.TextHash(yaml), Note: "why"}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	rule := func(id, more string) string { return "id: " + id + "\nwhen: 'true'\n" + more + "\n" }
	mode := func(id string) string {
		if st, ok := e.a.findRule(id); ok {
			return string(st.Mode)
		}
		return ""
	}
	waiting := func() map[string]RuleHubSent {
		t.Helper()
		var v RuleHubView
		call(200, "GET", "/api/rule-hub", "", &v)
		out := map[string]RuleHubSent{}
		for _, s := range v.Waiting {
			out[s.Rule] = s
		}
		return out
	}
	decide := func(want int, p state.HubProposal, body string) string {
		t.Helper()
		return call(want, "POST", "/api/rule-hub/inbox/"+p.ID, strings.ReplaceAll(body, "HASH", p.Hash), nil)
	}
	const take, reject = `{"hash":"HASH","take":true}`, `{"hash":"HASH","take":false,"note":"too wide"}`

	fresh := put(n.ID, "fresh", rule("fresh", "mode: enforce\naction: block"))
	opens := put(n.ID, "opens", rule("opens", "action: allow"))
	files := put(n.ID, "cart", rule("cart", "action: block"))
	put("ffffffff", "strangers", rule("strangers", "action: block"))
	odd := put(n.ID, "odd", rule("even", "action: block"))
	w := waiting()
	if len(w) != 4 || w["fresh"].Node != "office" || w["fresh"].Replaces || w["fresh"].Why != "" || w["fresh"].Note != "why" || w["fresh"].Local {
		t.Errorf("waiting: %+v", w)
	}
	if !slices.Equal(w["opens"].Asks, []string{"allow"}) || !strings.Contains(w["cart"].Why, "file here") || w["odd"].Why == "" {
		t.Errorf("what to look at: %+v", w)
	}
	if mode("fresh") != "" {
		t.Error("a rule runs that nobody took")
	}
	decide(409, files, take)
	decide(409, odd, take)
	decide(409, fresh, `{"hash":"another","take":true}`)
	decide(400, fresh, `{"hash":"HASH","take":true,"mode":"rule"}`)
	call(404, "POST", "/api/rule-hub/inbox/0000000000000000", take, nil)

	looks := f.looks
	decide(200, fresh, take)
	if mode("fresh") != string(engine.ModeShadow) || f.looks == looks {
		t.Errorf("taken: it runs in %q", mode("fresh"))
	}
	decide(404, fresh, take)
	decide(200, opens, reject)
	if of := f.inbox.Of(n.ID); mode("opens") != "" || !slices.ContainsFunc(of, func(p state.HubProposal) bool {
		return p.Rule == "opens" && p.State == state.HubRejected && p.Why == "too wide" && p.By == "bob"
	}) {
		t.Errorf("rejected: %q, %+v", mode("opens"), of)
	}

	// A new version of one enforced here: told, with what changes, and it
	// stays enforced.
	call(200, "PATCH", "/api/rules/fresh", `{"mode":"enforce"}`, nil)
	next := put(n.ID, "fresh", rule("fresh", "action: challenge"))
	if s := waiting()["fresh"]; !s.Replaces || s.Mode != "enforce" || !strings.Contains(s.Diff, "+action: challenge") {
		t.Errorf("a new version: %+v", s)
	}
	decide(200, next, take)
	if st, _ := e.a.findRule("fresh"); string(st.Mode) != "enforce" || string(st.Action) != "challenge" {
		t.Errorf("replaced: %+v", st)
	}
	third := put(n.ID, "third", rule("third", "action: block"))
	decide(200, third, `{"hash":"HASH","take":true,"mode":"enforce"}`)
	if mode("third") != "enforce" {
		t.Errorf("taken to enforce: %q", mode("third"))
	}

	// What cannot be stored waits again.
	stuck := put(n.ID, "stuck", rule("stuck", "action: block"))
	dir := filepath.Join(e.a.Config().CustomPolicies(), "stuck.yml")
	os.MkdirAll(dir, 0o755)
	decide(500, stuck, take)
	os.RemoveAll(dir)
	again, ok := waiting()["stuck"]
	if !ok {
		t.Fatal("lost: not stored, and not waiting")
	}
	decide(404, stuck, take)
	decide(200, state.HubProposal{ID: again.ID, Hash: again.Hash}, take)

	// keep is the mode it was shown with, also where the rule here has that
	// from its own text, and the new text has another.
	for id, c := range map[string][2]string{"quiet": {"mode: shadow", "mode: enforce"}, "strict": {"mode: enforce", "mode: 'off'"}, "bare": {"mode: shadow", "score: 5"}} {
		call(201, "POST", "/api/policies?mode=rule", rule(id, "score: 1\n"+c[0]), nil)
		p := put(n.ID, id, strings.Replace(rule(id, "score: 2\n"+c[1]), "score: 2\nscore: 5", "score: 5", 1))
		shown := waiting()[id].Mode
		if want := strings.TrimPrefix(c[0], "mode: "); shown != want {
			t.Errorf("%s is shown in %q", id, shown)
		}
		decide(200, p, take)
		if mode(id) != shown {
			t.Errorf("%s: shown in %q, runs in %q", id, shown, mode(id))
		}
	}

	// A change too long to show whole is not shown in part.
	long := put(n.ID, "quiet", strings.Repeat("# a line\n", 220)+rule("quiet", "score: 90"))
	if s := waiting()["quiet"]; s.Diff != "" || !s.Replaces || !strings.Contains(s.YAML, "score: 90") {
		t.Errorf("a long change: %.200s", s.Diff)
	}
	decide(200, long, reject)

	// A pack not shared.
	call(200, "PUT", "/api/rule-hub", `{"host":"rules.example.com","inbox":true,"packs":["shop"]}`, nil)
	put(n.ID, "last", rule("last", "action: block"))
	if !waiting()["last"].Local {
		t.Error("not told that it stays here")
	}
	call(200, "DELETE", "/api/rule-hub/nodes/"+n.ID, "", &v)
	if len(f.inbox.Of(n.ID)) != 0 || len(v.Waiting) != 0 {
		t.Errorf("a node removed: %+v", f.inbox.Of(n.ID))
	}
	last := put(n.ID, "late", rule("late", "action: block"))
	decide(404, last, take)
	if code := e.call("POST", "/v1/rule-hub/inbox/"+last.ID, "reader", []byte(take), nil); code != 401 && code != 403 {
		t.Errorf("decided with the read token: %d", code)
	}
}
