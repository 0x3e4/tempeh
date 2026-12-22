package policy

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// What the shipped rules make of an injection, once they are enforced:
// points a person hardly notices, and a script does.
func TestInjectionRules(t *testing.T) {
	const sql, script = `1' OR 1=1--`, `<script>alert(1)</script>`
	for _, c := range []struct {
		name     string
		category string
		mcp      bool
		query    string
		body     engine.BodyInfo
		times    int
		score    int
		action   engine.Action
	}{
		{"a person, SQL", "browser", false, "", engine.BodyInfo{SQLi: []string{"q"}}, 1, 25, engine.ActionAllow},
		{"a person, HTML", "browser", false, "", engine.BodyInfo{XSS: []string{"q"}}, 1, 15, engine.ActionAllow},
		{"a person, SQL four times", "browser", false, "", engine.BodyInfo{SQLi: []string{"q"}}, 4, 25, engine.ActionAllow},
		{"a person, SQL five times", "browser", false, "", engine.BodyInfo{SQLi: []string{"q"}}, 5, 55, engine.ActionTarpit},
		{"a person, HTML five times", "browser", false, "", engine.BodyInfo{XSS: []string{"q"}}, 5, 45, engine.ActionAllow},
		{"a script, SQL", "tool", false, "", engine.BodyInfo{SQLi: []string{"q"}}, 1, 70, engine.ActionTarpit},
		{"a script, HTML", "tool", false, "", engine.BodyInfo{XSS: []string{"q"}}, 1, 60, engine.ActionTarpit},
		{"a person, both", "browser", false, "q=" + url.QueryEscape(script), engine.BodyInfo{SQLi: []string{"q"}, XSS: []string{"p"}}, 1, 25, engine.ActionAllow},
		{"a script, both", "tool", false, "q=" + url.QueryEscape(sql+script), engine.BodyInfo{}, 1, 70, engine.ActionTarpit},
		{"a script, HTML five times", "tool", false, "", engine.BodyInfo{XSS: []string{"q"}}, 5, 90, engine.ActionBlock},
		{"a script, SQL five times", "tool", false, "", engine.BodyInfo{SQLi: []string{"q"}}, 5, 100, engine.ActionBlock},
		{"a script, SQL in the query", "tool", false, "id=" + url.QueryEscape(sql), engine.BodyInfo{}, 1, 70, engine.ActionTarpit},
		{"a person, HTML in the query", "browser", false, "q=" + url.QueryEscape(script), engine.BodyInfo{}, 1, 15, engine.ActionAllow},
		{"an agent's tool", "tool", true, "", engine.BodyInfo{SQLi: []string{"q"}, XSS: []string{"q"}}, 9, 0, engine.ActionAllow},
		{"a script, nothing", "tool", false, "q=red+shoes", engine.BodyInfo{Fields: []string{"q"}}, 9, 15, engine.ActionAllow},
	} {
		shipped, errs := LoadPaths([]string{"../../policies"})
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		var rules []engine.Rule
		for _, r := range shipped {
			m := r.Meta()
			if strings.HasSuffix(m.File, "injection.yaml") {
				if m.Mode != engine.ModeShadow {
					t.Errorf("%s does not start in shadow", m.ID)
				}
				m.Mode = engine.ModeEnforce
				rules = append(rules, r)
			} else if m.ID == "scripted-client" {
				rules = append(rules, r)
			}
		}
		if len(rules) != 5 {
			t.Fatalf("%d rules", len(rules))
		}
		rs := engine.NewRuleSet(rules, engine.Thresholds{Tarpit: 50, Block: 80})
		if !rs.ReadsBodyValues() {
			t.Fatal("the rules do not ask for the body's values")
		}
		var d engine.Decision
		for i := range c.times {
			// Each case its own client: a rule's counts are kept across sets.
			r := &engine.Request{Time: time.Unix(1_800_000_000+int64(i), 0), Method: "POST", Path: "/x", Query: c.query, ClientIP: c.name, Headers: map[string]string{}, Body: c.body}
			r.Client.Category = c.category
			if c.mcp {
				r.MCP.Endpoint = "main"
			}
			d = rs.Evaluate(r)
		}
		if d.Score != c.score || d.Action != c.action || len(d.Errors) > 0 {
			t.Errorf("%s: %d points, %s, %v; want %d, %s", c.name, d.Score, d.Action, d.Errors, c.score, c.action)
		}
	}
}

func TestInputs(t *testing.T) {
	for when, want := range map[string]inputs{
		`body.sqli.size() > 0`:                    {body: true},
		`body["xss"].size() > 0`:                  {body: true},
		`has(body.sqli)`:                          {body: true},
		`["sqli"].exists(k, body[k].size() > 0)`:  {body: true},
		`[0].exists(body, .body.xss.size() > 0)`:  {body: true},
		`"id" in req.sqli`:                        {query: true},
		`["xss"].exists(k, size(req[k]) > 0)`:     {query: true},
		`req.xss.size() + body.xss.size() > 0`:    {query: true, body: true},
		`req.path == "/sqli" && body.type == "x"`: {},
		`req.headers["sqli"] == "x"`:              {},
		`body.fields.exists(xss, xss == "sqli")`:  {},
	} {
		r, err := Compile(Spec{ID: "t", When: when}, "")
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if got := r.(*rule).inputs; got != want {
			t.Errorf("%s: %+v", when, got)
		}
		cond, _, err := CompileException(when)
		if err != nil || cond.(*exception).inputs != want {
			t.Errorf("%s as an exception: %+v, %v", when, cond, err)
		}
	}
}

// The body's values are looked at for a rule in use, its rate or its
// exception, and for nothing else.
func TestReadsBodyValues(t *testing.T) {
	set := func(s Spec, except string) *engine.RuleSet {
		t.Helper()
		s.ID = "t"
		r, err := Compile(s, "")
		if err != nil {
			t.Fatal(err)
		}
		rs := engine.NewRuleSet([]engine.Rule{r}, engine.Thresholds{Block: 80})
		if except != "" {
			cond, _, err := CompileException(except)
			if err != nil {
				t.Fatal(err)
			}
			rs.SetExceptions(map[string][]engine.Exception{"t": {{When: except, Cond: cond}}})
		}
		return rs
	}
	for _, c := range []struct {
		name   string
		s      Spec
		except string
		want   bool
	}{
		{"enforced", Spec{When: "body.sqli.size() > 0"}, "", true},
		{"in shadow", Spec{When: "body.sqli.size() > 0", Mode: "shadow"}, "", true},
		{"off", Spec{When: "body.sqli.size() > 0", Mode: "off"}, "", false},
		{"other", Spec{When: "body.type == 'form'"}, "", false},
		{"its rate", Spec{When: "true", Rate: &Rate{Limit: 1, By: `string(body.xss.size())`}}, "", true},
		{"its exception", Spec{When: "true"}, `"note" in body.sqli`, true},
		{"the exception of a rule that is off", Spec{When: "true", Mode: "off"}, `"note" in body.sqli`, false},
	} {
		if got := set(c.s, c.except).ReadsBodyValues(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestInjectionReads(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: "req.sqli.size() > 0 || body.xss.size() > 0"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Query: "id=1'+OR+1=1--", Body: engine.BodyInfo{XSS: []string{"bio"}}}
	if got := engine.ReadsOf(r, req); !reflect.DeepEqual(got, []engine.Read{{Name: "req.sqli", Value: "[id]"}, {Name: "body.xss", Value: "[bio]"}}) {
		t.Errorf("%v", got)
	}
	if ws := HistoryWarnings(r); len(ws) != 1 || !strings.Contains(ws[0], "body.sqli") {
		t.Errorf("%v", ws)
	}
	// By a list's name in an exception and in a rate, the query's as well.
	cond, _, err := CompileException(`"id" in req.sqli`)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := cond.Holds(&engine.Request{Query: "id=1'+OR+1=1--"}); !ok || err != nil {
		t.Errorf("exception: %v, %v", ok, err)
	}
	by, err := Compile(Spec{ID: "u", When: "true", Rate: &Rate{Limit: 1, By: `req.sqli[0]`}}, "")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if res, err := by.Eval(&engine.Request{Query: "id=1'+OR+1=1--"}, engine.PhaseRequest); err != nil || (res == engine.True) != (i == 1) {
			t.Errorf("rate %d: %v, %v", i, res, err)
		}
	}
}

// The exception the documentation shows holds for the field it names, and
// a decoy in it does not cover an attack elsewhere.
func TestInjectionException(t *testing.T) {
	cond, _, err := CompileException(`req.path_normalized.startsWith("/admin/posts") && body.sqli == ["content"] && req.sqli == []`)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		sqli  []string
		query string
		want  bool
	}{{[]string{"content"}, "", true}, {[]string{"content", "id"}, "", false}, {[]string{"id"}, "", false}, {[]string{"content"}, "id=1'+OR+1=1--", false}} {
		if ok, err := cond.Holds(&engine.Request{Path: "/admin/posts/1", Query: c.query, Body: engine.BodyInfo{SQLi: c.sqli}}); ok != c.want || err != nil {
			t.Errorf("%q %q: %v, %v", c.sqli, c.query, ok, err)
		}
	}
}
