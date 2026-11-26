package explain

import (
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// What a client sent cannot steer the terminal, nor make one text read as
// another: a path with a right-to-left override shows its escape instead.
func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"/admin":                        "/admin",
		"/a\x1b[2Jb":                    `/a\x1b[2Jb`,
		"/x\u202egnp.exe":               `/x\u202egnp.exe`,
		"bot\u200bname":                 `bot\u200bname`,
		"\u2066rtl\u2069":               `\u2066rtl\u2069`,
		"so\u00adft":                    `so\u00adft`,
		"line\u2028break":               `line\u2028break`,
		"\ufeffbom":                     `\ufeffbom`,
		"bad\xffutf8":                   "bad\ufffdutf8",
		"Gr\u00fc\u00dfe, \u65e5\u672c": "Gr\u00fc\u00dfe, \u65e5\u672c", // text in any script stays as it is
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

// A login attempt shows in the trace, and whether it failed.
func TestWriteLogin(t *testing.T) {
	var e events.Event
	e.Request.ID, e.Request.Method, e.Request.Host, e.Request.Path = "1", "POST", "sso.example.com", "/realms/main/login-actions/authenticate"
	e.Request.Login = engine.LoginInfo{Attempt: true, Endpoint: "sso.example.com/realms/main/login-actions/authenticate", Failed: true,
		ClientAttempts: 3, ClientAccounts: 2, ClientFailures: 2}
	var b strings.Builder
	Write(&b, &e)
	if !strings.Contains(b.String(), "  login: sso.example.com/realms/main/login-actions/authenticate, failed; this client 3 tries, 2 accounts, 2 failures\n") {
		t.Fatalf("trace:\n%s", b.String())
	}
}

// The trace says what the lookups said, cleaned: a third
// party's words.
func TestWriteLookups(t *testing.T) {
	prev := engine.LookupDefs()
	engine.SetLookups([]engine.LookupDef{
		{ID: "abuseipdb", Title: "AbuseIPDB", Fields: []engine.LookupField{{Name: "score", Type: "int"}, {Name: "usage", Type: "string"}}},
		{ID: "internetdb", Title: "Shodan InternetDB", Fields: []engine.LookupField{{Name: "ports", Type: "list", Items: "int"}}},
	})
	t.Cleanup(func() { engine.SetLookups(prev) })
	var e events.Event
	e.Request.ID = "1"
	e.Request.Client.Lookups = map[string]engine.Looked{
		"abuseipdb":  {Found: true, Values: map[string]any{"score": int64(87), "usage": "Data Center\nX"}},
		"internetdb": {Found: false},
	}
	var b strings.Builder
	Write(&b, &e)
	for _, want := range []string{"  AbuseIPDB: found score=87 usage=Data_CenterX\n",
		"  Shodan InternetDB: knows nothing of the address\n"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
}

// Without definitions (tempeh ctl why loads no configuration) the answer
// is printed as it came, by name; with them, also one that came through
// JSON, its lists as []any.
func TestWriteLookupsAsTheyCame(t *testing.T) {
	prev := engine.LookupDefs()
	engine.SetLookups(nil)
	t.Cleanup(func() { engine.SetLookups(prev) })
	var e events.Event
	e.Request.ID = "1"
	e.Request.Client.Lookups = map[string]engine.Looked{"internetdb": {Found: true, Values: map[string]any{"ports": []any{float64(22), float64(80)}, "vulns": float64(2)}}}
	var b strings.Builder
	Write(&b, &e)
	if !strings.Contains(b.String(), "  internetdb: found ports=22,80 vulns=2\n") {
		t.Fatalf("without definitions:\n%s", b.String())
	}
	engine.SetLookups([]engine.LookupDef{{ID: "internetdb", Title: "Shodan InternetDB", Fields: []engine.LookupField{{Name: "ports", Type: "list", Items: "int"}}}})
	b.Reset()
	Write(&b, &e)
	if !strings.Contains(b.String(), "  Shodan InternetDB: found ports=22,80\n") {
		t.Fatalf("with definitions:\n%s", b.String())
	}
}

// The trace says what the anomaly signal told the rules.
func TestWriteAnomaly(t *testing.T) {
	var e events.Event
	e.Request.Anomaly = engine.AnomalyInfo{Host: true, Route: true, Metrics: []string{"requests", "status_4xx"}, New: []string{"network"}}
	var b strings.Builder
	Write(&b, &e)
	if !strings.Contains(b.String(), "anomaly: open on its host and route (requests, status_4xx); new to the host: network") {
		t.Errorf("trace:\n%s", b.String())
	}
}

// The trace names the allow rule that decided and marks what it
// overruled; a bonus reads -20.
func TestWriteTrusted(t *testing.T) {
	var e events.Event
	e.Request.ID, e.Request.Method, e.Request.Host, e.Request.Path = "1", "GET", "git.example.com", "/team/app.git/info/refs"
	e.Decision = engine.Decision{Action: engine.ActionAllow, ShadowAction: engine.ActionAllow, Reason: "mine", Trusted: "mine",
		Matches: []engine.Match{{Rule: "bonus", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: -20, Overruled: true},
			{Rule: "mine", Mode: engine.ModeEnforce, Action: engine.ActionAllow},
			{Rule: "keyword", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: 30, Overruled: true}}}
	var b strings.Builder
	Write(&b, &e)
	for _, want := range []string{"your allow rule mine decided", "(-20) overruled", "(+30) overruled"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
}
