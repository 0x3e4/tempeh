package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/rulesource"
)

// fakeSourcer takes what the test publishes, as the worker's syncer does.
type fakeSourcer struct {
	t    *testing.T
	a    *API
	seq  int64
	yaml string
	err  error

	sent    []rulesource.Proposal
	sendErr error
}

func (f *fakeSourcer) file(src rulesource.Source) string {
	return rulesource.StateFile(f.a.Config().RuleSourcesDir(), src.Name)
}

func (f *fakeSourcer) write(src rulesource.Source, st *rulesource.State) {
	b, err := st.Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(f.file(src)), 0o755)
	if err := os.WriteFile(f.file(src), b, 0o644); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.a.Reload(); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeSourcer) Checked(rulesource.Source) RuleSourceCheck {
	c := RuleSourceCheck{Checked: time.Now()}
	if f.err != nil {
		c.Error = f.err.Error()
	}
	return c
}

func (f *fakeSourcer) Sync(_ context.Context, src rulesource.Source) (*rulesource.Diff, error) {
	if f.err != nil {
		return nil, f.err
	}
	rel := rulesource.NewRelease(src.Name, "", []rulesource.Pack{{Name: "web", YAML: f.yaml}, {Name: "bots", YAML: "rules: []\n"}}, nil, nil, time.Now())
	rel.Sequence = f.seq
	text, _ := json.Marshal(rel)
	running := map[string]rulesource.Running{}
	for _, r := range f.a.Edge.Engine.Rules().Rules {
		running[r.Meta().ID] = rulesource.Running{Mode: r.Meta().Mode, Local: r.Meta().Origin == ""}
	}
	prev, _ := rulesource.ReadState(f.a.Config().RuleSourcesDir(), src.Name)
	st, d := rulesource.Plan(prev, src, rel, string(text), running, nil)
	f.write(src, st)
	return d, nil
}

func (f *fakeSourcer) Send(_ context.Context, src rulesource.Source, p rulesource.Proposal, by string) (rulesource.Sent, error) {
	f.sent = append(f.sent, p)
	if f.sendErr != nil {
		return rulesource.Sent{}, f.sendErr
	}
	spec, _ := rulesource.Spec(p.Rule)
	st, err := rulesource.ReadState(f.a.Config().RuleSourcesDir(), src.Name)
	if err != nil || st == nil {
		st = &rulesource.State{}
	}
	s := rulesource.Sent{Hash: rulesource.TextHash(p.Rule), At: time.Now(), By: by, State: rulesource.Waiting}
	f.write(src, st.WithSent(spec.ID, s))
	return s, nil
}

func (f *fakeSourcer) Decide(src rulesource.Source, id, hash string, take bool) error {
	st, _ := rulesource.ReadState(f.a.Config().RuleSourcesDir(), src.Name)
	st, err := st.Decide(strings.TrimPrefix(id, src.Name+"."), hash, take)
	if err == nil {
		f.write(src, st)
	}
	return err
}

func TestRuleSourcesOnTheDashboard(t *testing.T) {
	e := setup(t)
	withAudit(t, e)
	path := withConfigFile(t, e)
	b, _ := os.ReadFile(path)
	os.WriteFile(path, append(b, []byte("rule_sources: {dir: "+filepath.ToSlash(filepath.Join(e.dir, "sources"))+"}\n")...), 0o644)
	if _, err := e.a.Reload(); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	key := rulesource.KeyText(pub)
	f := &fakeSourcer{t: t, a: e.a, seq: 1, yaml: "rules:\n  # Why it is there.\n  - {id: x, title: X, when: 'req.path == \"/1\"', action: block}\n"}
	e.a.RuleSources = f
	c := dashboardActions(t, e)
	call := func(want int, method, p, body string) (rep RuleSources) {
		t.Helper()
		code, b := c.do(method, p, body, nil)
		if code != want {
			t.Fatalf("%s %s: %d %s", method, p, code, b)
		}
		if code == 200 {
			if err := json.Unmarshal([]byte(b), &rep); err != nil {
				t.Fatal(err)
			}
		}
		return rep
	}
	rule := func(id string) *engine.Meta {
		for _, r := range e.a.Edge.Engine.Rules().Rules {
			if r.Meta().ID == id {
				return r.Meta()
			}
		}
		return nil
	}

	rep := call(200, "GET", "/api/rule-sources", "")
	if len(rep.Sources) != 0 || len(rep.Presets) != 2 || rep.Presets[0].Name != "tempeh" || rep.Presets[1].Name != "community" || !rep.Writes {
		t.Fatalf("nothing yet: %+v", rep)
	}
	for body, want := range map[string]int{
		`{"name":"team","url":"http://rules.example.com/","key":"` + key + `"}`:    400,
		`{"name":"team","url":"https://127.0.0.1/","key":"` + key + `"}`:           400,
		`{"name":"team","url":"https://rules.example.com/","key":"x"}`:             400,
		`{"name":"team","url":"https://rules.example.com/","surprise":true}`:       400,
		`{"name":"tempeh","url":"https://rules.example.com/","key":"` + key + `"}`: 400,
	} {
		call(want, "POST", "/api/rule-sources", body)
	}
	fileLacks(t, path, "rules.example.com")

	add := `{"name":"team","url":"https://rules.example.com/","key":"` + key + `"}`
	rep = call(200, "POST", "/api/rule-sources", add)
	fileHas(t, path, "url: https://rules.example.com/")
	s := rep.Sources[0]
	if s.Release != 1 || s.Rules != 1 || s.Trust != "review" || len(s.Offers) != 2 || rule("team.x").Mode != engine.ModeShadow {
		t.Fatalf("added: %+v", s)
	}
	call(409, "POST", "/api/rule-sources", add)

	// The rule's text, as it was published, comments and all.
	if code, b := c.do("GET", "/api/rules/team.x/source", "", nil); code != 200 || !strings.Contains(b, "/1") {
		t.Errorf("source text: %d %s", code, b)
	}

	call2 := func(want int, method, p, body string) {
		t.Helper()
		if code, b := c.do(method, p, body, nil); code != want {
			t.Fatalf("%s %s: %d %s", method, p, code, b)
		}
	}
	call2(200, "PATCH", "/api/rules/team.x", `{"mode":"enforce"}`)
	f.seq, f.yaml = 2, strings.Replace(f.yaml, "/1", "/2", 1)
	rep = call(200, "POST", "/api/rule-sources/team/sync", "")
	if len(rep.Sources[0].Changes) != 1 || rep.Sources[0].Rules != 1 {
		t.Fatalf("a change: %+v", rep.Sources[0])
	}
	ch := rep.Sources[0].Changes[0]
	if ch.ID != "team.x" || ch.Title != "X" || !strings.Contains(ch.Old, "/1") || !strings.Contains(ch.New, "/2") || !strings.Contains(ch.Diff, "\n-") || !strings.Contains(ch.Diff, "\n+") {
		t.Errorf("the change: %+v", ch)
	}
	if rule("team.x").Mode != engine.ModeEnforce || rule("team.x@next") == nil {
		t.Error("both versions should run")
	}
	call2(409, "PATCH", "/api/rules/"+url.PathEscape("team.x@next"), `{"mode":"enforce"}`)
	call2(409, "POST", "/api/rules/"+url.PathEscape("team.x@next")+"/exceptions", `{"when":"req.path == \"/ok\""}`)

	at := "/api/rule-sources/team/changes/team.x"
	call(409, "POST", at, `{"hash":"other","take":true}`)
	call(404, "POST", "/api/rule-sources/team/changes/team.y", `{"hash":"x","take":true}`)
	call(404, "POST", "/api/rule-sources/nope/changes/team.x", `{"hash":"x","take":true}`)
	rep = call(200, "POST", at, `{"hash":"`+ch.Hash+`","take":true}`)
	if len(rep.Sources[0].Changes) != 0 || rule("team.x@next") != nil || rule("team.x").Mode != engine.ModeEnforce {
		t.Errorf("taken: %+v", rep.Sources[0])
	}

	// Its settings change, its address and key do not.
	call(400, "PUT", "/api/rule-sources/team", `{"url":"https://other.example.com/","trust":"full"}`)
	rep = call(200, "PUT", "/api/rule-sources/team", `{"packs":["bots"],"trust":"full"}`)
	fileHas(t, path, "trust: full")
	if s := rep.Sources[0]; s.Rules != 0 || s.Trust != "full" || rule("team.x") != nil {
		t.Errorf("another pack: %+v", s)
	}

	// A source that cannot be read stays subscribed to, and says why.
	f.err = errors.New("download: HTTP 503")
	if rep = call(200, "POST", "/api/rule-sources/team/sync", ""); rep.Sources[0].Error != f.err.Error() {
		t.Errorf("a failed look: %+v", rep.Sources[0])
	}
	f.err = nil

	if rep = call(200, "DELETE", "/api/rule-sources/team", ""); len(rep.Sources) != 0 {
		t.Errorf("removed: %+v", rep)
	}
	fileLacks(t, path, "rules.example.com")
	call(404, "DELETE", "/api/rule-sources/team", "")

	var p audit.Page
	e.call("GET", "/v1/audit?since=1h&q=team&n=50", "admin", nil, &p)
	log, _ := json.Marshal(p)
	for _, want := range []string{key, "https://rules.example.com/", ch.Hash} {
		if !strings.Contains(string(log), want) {
			t.Errorf("the audit log lacks %s", want)
		}
	}
}

// Subscribing decides which rules run: only an admin may, and only where
// tempeh may write its file.
func TestRuleSourcesNeedAnAdminAndTheFile(t *testing.T) {
	e := setup(t)
	if code := e.call("POST", "/v1/rule-sources", "viewer", []byte(`{"preset":"tempeh"}`), nil); code != 403 && code != 401 {
		t.Errorf("a viewer: %d", code)
	}
	cfg := e.a.Config()
	cfg.RuleSources.Dir = e.dir
	if code := e.call("POST", "/v1/rule-sources", "admin", []byte(`{"preset":"tempeh"}`), nil); code != 409 {
		t.Errorf("without a file to write into: %d", code)
	}
}
