package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

type fakeHub struct {
	nodes *state.HubNodes
	inbox *state.HubInbox
	looks int
	rel   RuleHubRelease
}

const hubKeyText = "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func (f *fakeHub) Published() RuleHubRelease { return f.rel }
func (f *fakeHub) Key() (string, error)      { return hubKeyText, nil }
func (f *fakeHub) Look()                     { f.looks++ }
func (f *fakeHub) Nodes() *state.HubNodes    { return f.nodes }
func (f *fakeHub) Inbox() *state.HubInbox    { return f.inbox }

// hubEnv is an API whose tempeh.yaml it may write, with a policy file of
// its own and the bans in a file.
func hubEnv(t *testing.T) (*env, *fakeHub, string) {
	t.Helper()
	e := setup(t)
	withAudit(t, e)
	path := withConfigFile(t, e)
	rules := filepath.Join(e.dir, "shop.yaml")
	os.WriteFile(rules, []byte("rules:\n  - {id: cart, when: 'req.path == \"/cart\"', action: block}\n"), 0o644)
	b, _ := os.ReadFile(path)
	s := strings.Replace(string(b), "policies: [../../policies]", "policies: [../../policies, "+filepath.ToSlash(rules)+"]", 1)
	s = strings.Replace(s, "state: {", "state: {bans_file: "+filepath.ToSlash(filepath.Join(e.dir, "bans.json"))+", ", 1)
	os.WriteFile(path, []byte(s), 0o644)
	if _, err := e.a.Reload(); err != nil {
		t.Fatal(err)
	}
	e.a.Secrets, _ = state.NewSecrets("", nil)
	nodes, _ := state.NewHubNodes("", "")
	inbox, _ := state.NewHubInbox("")
	f := &fakeHub{nodes: nodes, inbox: inbox}
	e.a.RuleHub = f
	return e, f, path
}

func TestRuleHubOnTheDashboard(t *testing.T) {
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
	call(200, "GET", "/api/rule-hub", "", &v)
	if v.On || !v.Writes || len(v.Offers) != 1 || v.Offers[0].Name != "shop" || !v.Offers[0].Shared || v.Key != "" {
		t.Errorf("off: %+v", v)
	}
	call(409, "POST", "/api/rule-hub/nodes", `{"name":"office"}`, nil)
	for _, body := range []string{`{}`, `{"host":"https://x.example.com"}`, `{"host":"rules.example.com","packs":["default"]}`, `{"host":"rules.example.com","key":"x"}`, `{`} {
		call(400, "PUT", "/api/rule-hub", body, nil)
	}
	v = RuleHubView{}
	call(200, "PUT", "/api/rule-hub", `{"host":"Rules.example.com","packs":["shop"]}`, &v)
	if !v.On || v.URL != "https://rules.example.com"+rulesource.HubPath || v.Key != hubKeyText || f.looks != 1 {
		t.Errorf("on: %+v", v)
	}
	fileHas(t, path, "rule_hub:")
	fileHas(t, path, "host: rules.example.com")

	var made RuleHubJoin
	call(201, "POST", "/api/rule-hub/nodes", `{"name":" office "}`, &made)
	j, err := rulesource.ParseJoin(made.Code)
	if err != nil || j.Name != "hub" || j.URL != v.URL || j.Key != hubKeyText || made.Node.Name != "office" {
		t.Fatalf("the code: %+v, %v", j, err)
	}
	if _, ok := f.nodes.Match(j.Token, time.Now()); !ok {
		t.Error("the token in the code is not the node's")
	}
	call(409, "POST", "/api/rule-hub/nodes", `{"name":"OFFICE"}`, nil)
	call(400, "POST", "/api/rule-hub/nodes", `{"name":"my office"}`, nil)
	f.rel = RuleHubRelease{Number: 9}
	f.nodes.Looked(made.Node.ID, 9, time.Now())
	v = RuleHubView{}
	if b := call(200, "GET", "/api/rule-hub", "", &v); len(v.Nodes) != 1 || !v.Nodes[0].Current || strings.Contains(b, j.Token) || strings.Contains(b, "hash") {
		t.Errorf("listed: %s", b)
	}

	// Neither the audit log nor the file has the token.
	for _, name := range []string{path, filepath.Join(e.dir, "audit.jsonl")} {
		if b, _ := os.ReadFile(name); bytes.Contains(b, []byte(j.Token)) || bytes.Contains(b, []byte(made.Code)) {
			t.Errorf("%s holds the token", name)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "audit.jsonl")); !bytes.Contains(b, []byte(made.Node.ID)) {
		t.Error("the audit log does not name the node")
	}

	call(404, "DELETE", "/api/rule-hub/nodes/00000000", "", nil)
	call(200, "DELETE", "/api/rule-hub/nodes/"+made.Node.ID, "", &v)
	if len(v.Nodes) != 0 {
		t.Errorf("removed: %+v", v.Nodes)
	}
	v = RuleHubView{}
	call(200, "DELETE", "/api/rule-hub", "", &v)
	if b, _ := os.ReadFile(path); v.On || bytes.Contains(b, []byte("rule_hub")) {
		t.Errorf("off again: %+v\n%s", v, b)
	}

	for _, m := range [][2]string{{"PUT", "/v1/rule-hub"}, {"DELETE", "/v1/rule-hub"}, {"POST", "/v1/rule-hub/nodes"}, {"DELETE", "/v1/rule-hub/nodes/x"}} {
		if code := e.call(m[0], m[1], "reader", []byte(`{"host":"rules.example.com"}`), nil); code != http.StatusForbidden && code != http.StatusUnauthorized {
			t.Errorf("%v with the read token: %d", m, code)
		}
	}
	if code := e.call("GET", "/v1/rule-hub", "reader", nil, &v); code != 200 {
		t.Errorf("read: %d", code)
	}
}

// A connection code brings a source with a token of its own, kept as a
// secret and gone with the source.
func TestJoinARuleHub(t *testing.T) {
	e, _, path := hubEnv(t)
	seen := ""
	f := &fakeSourcer{t: t, a: e.a, seq: 1, yaml: "rules: []\n"}
	e.a.RuleSources = f
	secret := func(name string) string { return e.a.Secrets.Values()[state.SecretRuleSource+name] }
	token := "tempehnode_01234567_" + strings.Repeat("a", 43)
	code := func(url, token string) string {
		return rulesource.Join{Name: "home", URL: url, Key: hubKeyText, Token: token}.Code()
	}
	const url = "https://rules.example.com" + rulesource.HubPath
	call := func(want int, method, p string, body map[string]any) (rep RuleSources) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, e.admin.URL+p, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer admin")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		buf.ReadFrom(resp.Body)
		seen += buf.String()
		if resp.StatusCode != want {
			t.Fatalf("%s %v: %d %s", method, body, resp.StatusCode, buf.String())
		}
		json.Unmarshal(buf.Bytes(), &rep)
		return rep
	}

	for _, bad := range []map[string]any{
		{"join": "tempeh-join-1.x"},
		{"join": code(url, token), "url": "https://other.example.com/"},
		{"join": code("http://rules.example.com/", token)},
		{"join": code("https://127.0.0.1/x", token)},
		{"join": code(url, token), "name": "A name"},
		{"name": "x", "url": url, "key": hubKeyText, "token_file": "/etc/passwd"}, // only tempeh.yaml names a file
		{"name": "x", "url": url, "key": hubKeyText, "token": token},
	} {
		call(400, "POST", "/v1/rule-sources", bad)
	}
	if len(e.a.Secrets.Values()) != 0 {
		t.Error("a refused code leaves a secret")
	}

	rep := call(200, "POST", "/v1/rule-sources", map[string]any{"join": code(url, token), "trust": "full"})
	if len(rep.Sources) != 1 || rep.Sources[0].Name != "home" || !rep.Sources[0].Private || rep.Sources[0].Every != "5m0s" || rep.Sources[0].Trust != "full" {
		t.Fatalf("joined: %+v", rep.Sources)
	}
	if secret("home") != url+" "+token {
		t.Errorf("the secret: %q", secret("home"))
	}
	fileHas(t, path, "every: 5m")

	// Its packs and trust changed, the rest stays.
	call(200, "PUT", "/v1/rule-sources/home", map[string]any{"packs": []string{"web"}, "trust": "review"})
	fileHas(t, path, "every: 5m")

	// A new code of the same hub changes the token only.
	token2 := "tempehnode_76543210_" + strings.Repeat("b", 43)
	call(400, "PUT", "/v1/rule-sources/home", map[string]any{"join": code("https://other.example.com/", token2)})
	rep = call(200, "PUT", "/v1/rule-sources/home", map[string]any{"join": code(url, token2)})
	if secret("home") != url+" "+token2 || len(rep.Sources[0].Packs) != 1 {
		t.Errorf("a new code: %q, %+v", secret("home"), rep.Sources[0])
	}
	for _, where := range []string{path, filepath.Join(e.dir, "audit.jsonl")} {
		b, _ := os.ReadFile(where)
		seen += string(b)
	}
	if strings.Contains(seen, token) || strings.Contains(seen, token2) {
		t.Error("an answer, the audit log or tempeh.yaml has the token")
	}

	call(200, "DELETE", "/v1/rule-sources/home", nil)
	if secret("home") != "" {
		t.Error("the token stays when the source goes")
	}

	// It does not come: nor does its token stay.
	os.WriteFile(path, []byte("rule_sources: {sources: ["), 0o644)
	call(400, "POST", "/v1/rule-sources", map[string]any{"join": code(url, token)})
	if secret("home") != "" {
		t.Error("the token stays without its source")
	}
}
