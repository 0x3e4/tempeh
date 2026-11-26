package api

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/state"
)

func exceptionBody(when, note string) []byte {
	b, _ := json.Marshal(ExceptionRequest{When: when, Note: note})
	return b
}

// sensitive reports how the loaded rules judge a probe of /.env on host:
// the sensitive-files match, and the exception that took it.
func sensitive(e *env, host string) (matched bool, exception string) {
	d := e.a.Edge.Engine.Rules().Evaluate(&engine.Request{Method: "GET", Host: host, Path: "/.env"})
	for _, m := range d.Matches {
		if m.Rule == "sensitive-files" {
			return true, m.Exception
		}
	}
	return false, ""
}

// Where tempeh.yaml is not written, an exception made through the API is
// kept in the data directory, taken up at once, and taken out again; one
// that is broken, there already, for no rule or of someone without the
// role is refused.
func TestExceptionsStore(t *testing.T) {
	e := setup(t)
	x, _ := state.NewExceptions("")
	e.a.Exceptions = x
	cfg := e.a.Config()
	e.a.Reload = func() (*config.Diagnostics, error) {
		rs, d := cfg.BuildRules(e.a.Modes.All(), x.List())
		e.a.Edge.Engine.Swap(rs)
		return d, nil
	}
	const when = `req.host_normalized == "git.example.com"`
	path := "/v1/rules/sensitive-files/exceptions"
	if code := e.call("POST", path, "reader", exceptionBody(when, ""), nil); code != 403 {
		t.Errorf("a reader: %d", code)
	}
	for name, body := range map[string][]byte{
		"broken": exceptionBody(`req.host ==`, ""), "empty": exceptionBody(" ", ""), "resp": exceptionBody(`resp.status == 200`, ""),
		"long note": exceptionBody(when, strings.Repeat("x", 201)),
	} {
		if code := e.call("POST", path, "admin", body, nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := e.call("POST", "/v1/rules/nope/exceptions", "admin", exceptionBody(when, ""), nil); code != 404 {
		t.Errorf("no such rule: %d", code)
	}

	var st engine.RuleStat
	if code := e.call("POST", path, "admin", exceptionBody(when, "our git server"), &st); code != 200 ||
		len(st.Exceptions) != 1 || st.Exceptions[0].From != engine.FromDashboard || st.Exceptions[0].By == "" {
		t.Fatalf("%d %+v", code, st.Exceptions)
	}
	if code := e.call("POST", path, "admin", exceptionBody(when, ""), nil); code != 409 {
		t.Errorf("twice: %d", code)
	}
	if _, ex := sensitive(e, "git.example.com"); ex != "our git server" {
		t.Errorf("not taken up: %q", ex)
	}
	if matched, ex := sensitive(e, "shop.example.com"); !matched || ex != "" {
		t.Errorf("elsewhere: %v %q", matched, ex)
	}

	st = engine.RuleStat{}
	code := e.call("DELETE", path, "admin", exceptionBody(when, ""), &st)
	if code != 200 || len(st.Exceptions) != 0 || len(x.List()) != 0 {
		t.Errorf("removed: %d %+v", code, st.Exceptions)
	}
	if _, ex := sensitive(e, "git.example.com"); ex != "" {
		t.Errorf("still taken: %q", ex)
	}
	if code := e.call("DELETE", path, "admin", exceptionBody(when, ""), nil); code != 404 {
		t.Errorf("gone twice: %d", code)
	}
}

// Where tempeh.yaml is written, exceptions go into rule_exceptions, the
// last one of a rule with its key.
func TestExceptionsFile(t *testing.T) {
	e := setup(t)
	file := withConfigFile(t, e)
	path := "/v1/rules/sensitive-files/exceptions"
	one, two := `req.host_normalized == "git.example.com"`, `client.asn == 64500`
	for _, w := range []string{one, two} {
		if code := e.call("POST", path, "admin", exceptionBody(w, "mine"), nil); code != 200 {
			t.Fatalf("%s: %d", w, code)
		}
	}
	fileHas(t, file, "rule_exceptions:")
	fileHas(t, file, "client.asn == 64500")
	if _, ex := sensitive(e, "git.example.com"); ex != "mine" {
		t.Errorf("not taken up: %q", ex)
	}
	var st engine.RuleStat
	if code := e.call("DELETE", path, "admin", exceptionBody(one, ""), &st); code != 200 || len(st.Exceptions) != 1 {
		t.Fatalf("one out: %d %+v", code, st.Exceptions)
	}
	fileLacks(t, file, "git.example.com")
	st = engine.RuleStat{}
	if code := e.call("DELETE", path, "admin", exceptionBody(two, ""), &st); code != 200 || len(st.Exceptions) != 0 {
		t.Fatalf("the last out: %d %+v", code, st.Exceptions)
	}
	fileLacks(t, file, "sensitive-files:")
}

// The test says what an exception would take of the decisions in memory
// where the rule matched, and changes nothing.
func TestExceptionTest(t *testing.T) {
	e := setup(t)
	for i, host := range []string{"git.example.com", "git.example.com", "shop.example.com"} {
		var ev events.Event
		ev.Request = engine.Request{ID: string(rune('a' + i)), Time: time.Now(), Method: "GET", Host: host, Path: "/.env", Status: 403}
		ev.Decision = engine.Decision{Action: engine.ActionBlock, Matches: []engine.Match{{Rule: "sensitive-files", Source: "policy", Mode: engine.ModeEnforce, Action: engine.ActionBlock}}}
		e.a.Edge.Events.Record(ev)
	}
	var res ExceptionTest
	body := exceptionBody(`req.host_normalized == "git.example.com"`, "")
	if code := e.call("POST", "/v1/rules/sensitive-files/exceptions/test", "reader", body, &res); code != 200 ||
		res.Matched != 3 || res.Taken != 2 || len(res.TakenSamples) != 2 || len(res.LeftSamples) != 1 {
		t.Fatalf("%d %+v", code, res)
	}
	if code := e.call("POST", "/v1/rules/sensitive-files/exceptions/test", "reader", exceptionBody(`req.host ==`, ""), nil); code != 400 {
		t.Errorf("broken: %d", code)
	}
}

// The pieces offered from a decision are the client's values, quoted:
// joined, they compile and hold for that request, whatever its path holds.
func TestExceptionParts(t *testing.T) {
	q := &engine.Request{Method: "GET", Host: "Git.Example.com", Path: "/a\"b\\c\n/%22d", ClientIP: "198.51.100.7", Route: "/a/{}"}
	q.Client.ASN, q.Client.ASOrg = 64500, "Example Net"
	parts := exceptionParts(q)
	var whens []string
	for _, p := range parts {
		whens = append(whens, p.When)
	}
	if len(parts) != 5 {
		t.Fatalf("%+v", parts)
	}
	cond, _, err := policy.CompileException(strings.Join(whens, " && "))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := cond.Holds(q); !ok || err != nil {
		t.Errorf("does not hold for its own request: %v %v", ok, err)
	}
	q.ClientIP = "x7f3a" // a pseudonym: no address to offer
	if got := exceptionParts(q); len(got) != 4 {
		t.Errorf("a pseudonym offered: %+v", got)
	}
}

// A removal takes the condition out wherever it is kept, both places at
// once; an item of the rule's in the file that did not load, or was
// written by hand since, stays; and one kept for a rule that went can be
// taken out.
func TestExceptionRemoval(t *testing.T) {
	e := setup(t)
	x, _ := state.NewExceptions("")
	e.a.Exceptions = x
	file := withConfigFile(t, e)
	path := "/v1/rules/sensitive-files/exceptions"
	const both, mine = `req.host_normalized == "git.example.com"`, `client.asn == 64500`
	if code := e.call("POST", path, "admin", exceptionBody(both, ""), nil); code != 200 {
		t.Fatalf("add: %d", code)
	}
	if err := x.Add(state.RuleException{Rule: "sensitive-files", When: both}); err != nil {
		t.Fatal(err)
	}
	// One added by hand, not taken up yet.
	b, _ := os.ReadFile(file)
	hand := strings.Replace(string(b), "    - when: "+both, "    - when: "+both+"\n    - when: "+mine, 1)
	if hand == string(b) {
		t.Fatalf("the file is not as expected:\n%s", b)
	}
	if err := os.WriteFile(file, []byte(hand), 0o644); err != nil {
		t.Fatal(err)
	}
	var st engine.RuleStat
	if code := e.call("DELETE", path, "admin", exceptionBody(both, ""), &st); code != 200 {
		t.Fatalf("remove: %d", code)
	}
	if len(x.List()) != 0 {
		t.Errorf("the table's copy stayed: %+v", x.List())
	}
	fileLacks(t, file, "git.example.com")
	fileHas(t, file, mine)
	if len(st.Exceptions) != 1 || st.Exceptions[0].When != mine {
		t.Errorf("after the removal: %+v", st.Exceptions)
	}

	if err := x.Add(state.RuleException{Rule: "gone", When: "true"}); err != nil {
		t.Fatal(err)
	}
	if code := e.call("DELETE", "/v1/rules/gone/exceptions", "admin", exceptionBody("true", ""), nil); code != 200 || len(x.List()) != 0 {
		t.Errorf("a gone rule's: %d %+v", code, x.List())
	}
	if code := e.call("POST", "/v1/rules/gone/exceptions", "admin", exceptionBody("true", ""), nil); code != 404 {
		t.Errorf("added for a gone rule: %d", code)
	}
}

// The dashboard offers the pieces of a decision it holds.
func TestEventExceptionParts(t *testing.T) {
	e := setup(t)
	dash := dashboardActions(t, e)
	var ev events.Event
	ev.Request = engine.Request{ID: "ev1", Time: time.Now(), Method: "GET", Host: "git.example.com", Path: "/team/app.git/info/refs", ClientIP: "198.51.100.7"}
	e.a.Edge.Events.Record(ev)
	code, body := dash.do("GET", "/api/events/ev1/exception", "", nil)
	if code != 200 || !strings.Contains(body, `req.host_normalized == \"git.example.com\"`) || !strings.Contains(body, `"key": "address"`) {
		t.Errorf("%d %s", code, body)
	}
	if code, _ := dash.do("GET", "/api/events/nope/exception", "", nil); code != 404 {
		t.Errorf("no such decision: %d", code)
	}
}
