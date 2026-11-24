package policy

import (
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

func TestCompileAndEval(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `req.path.startsWith("/admin") && cidr("10.0.0.0/8").containsIP(req.ip) && client.rate_1m > 5`, Action: "block"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Path: "/admin/users", ClientIP: "10.1.2.3", Headers: map[string]string{}}
	req.Client.Rate1m = 6
	if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.True {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, _ := r.Eval(&engine.Request{Path: "/admin", ClientIP: "192.0.2.1", Headers: map[string]string{}}, engine.PhaseRequest); got != engine.False {
		t.Fatalf("outside cidr: got %v", got)
	}
}

func TestResponsePhaseSeesStatus(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `resp.status == 404`, Phase: "response", Score: 5}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Headers: map[string]string{}}
	if got, _ := r.Eval(req, engine.PhaseRequest); got != engine.False {
		t.Fatal("status 0 should not match")
	}
	req.Status = 404 // the cached activation must pick up the new status
	if got, _ := r.Eval(req, engine.PhaseResponse); got != engine.True {
		t.Fatal("status 404 should match")
	}
}

func TestCompileErrors(t *testing.T) {
	for name, s := range map[string]Spec{
		"no id":        {When: "true"},
		"syntax":       {ID: "x", When: "req.path =="},
		"not bool":     {ID: "x", When: `req.path + "x" == 1`},
		"bad action":   {ID: "x", When: "true", Action: "nuke"},
		"bad mode":     {ID: "x", When: "true", Mode: "maybe"},
		"resp + allow": {ID: "x", When: "true", Phase: "response", Action: "allow"},
		"unknown var":  {ID: "x", When: "request.path == '/'"},
	} {
		if _, err := Compile(s, ""); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestRepositoryPolicies(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(rules) == 0 {
		t.Fatal("no rules")
	}
}

func TestBodyVariables(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `body.type == "multipart" && "PHP_SESSION_UPLOAD_PROGRESS" in body.fields && body.files > 0`, Action: "block"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Headers: map[string]string{}, Body: engine.BodyInfo{Type: "multipart",
		Fields: []string{"PHP_SESSION_UPLOAD_PROGRESS", "f"}, Files: 1}}
	if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.True {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := r.Eval(&engine.Request{Headers: map[string]string{}}, engine.PhaseRequest); err != nil || got != engine.False {
		t.Fatalf("without a body: %v, %v", got, err)
	}
}

// Shares and averages are doubles; comparing them with an int literal
// works as people write it.
func TestSwarmVariables(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `swarm.ips_1m >= 200 && swarm.per_ip < 5 && swarm.cookieless > 0.9 && swarm.spread >= 1`, Action: "challenge"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Headers: map[string]string{}, Swarm: engine.SwarmInfo{IPs1m: 250, PerIP: 1.2, Cookieless: 1, Spread: 1}}
	if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.True {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := r.Eval(&engine.Request{Headers: map[string]string{}}, engine.PhaseRequest); err != nil || got != engine.False {
		t.Fatalf("without a swarm: %v, %v", got, err)
	}
}

// The rules shipped refuse no ordinary large request for their cost; a
// rule that runs a long regex over the whole path does.
func TestCostWarnings(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if w := CostWarnings(rules); len(w) != 0 {
		t.Errorf("shipped rules too costly for an ordinary large request: %v", w)
	}
	long := `req.path.matches("(` + strings.Repeat("abcdefghij|", 60) + `z)+$")`
	costly, err := Compile(Spec{ID: "long-regex", When: long, Action: "block"}, "mine.yaml")
	if err != nil {
		t.Fatal(err)
	}
	scoring, _ := Compile(Spec{ID: "long-regex-score", When: long, Score: 10}, "mine.yaml")
	w := CostWarnings([]engine.Rule{costly, scoring})
	if len(w) != 1 || !strings.Contains(w[0], "long-regex (mine.yaml)") {
		t.Errorf("warnings: %v", w)
	}
}

// sensitive-files catches a backup or dump with path parameters after its
// name, which Tomcat, Jetty and Spring drop before they serve the file.
func TestSensitiveFilesWithPathParams(t *testing.T) {
	rules, _ := LoadPaths([]string{"../../policies"})
	var sf engine.Rule
	for _, r := range rules {
		if r.Meta().ID == "sensitive-files" {
			sf = r
		}
	}
	if sf == nil {
		t.Fatal("no sensitive-files")
	}
	for p, want := range map[string]bool{
		"/db.sql": true, "/db.sql;x": true, "/backup/site.BAK;jsessionid=1": true, "/.env;x": true,
		"/sql/list": false, "/db.sql/page": false, "/docs;v=2": false,
	} {
		got, err := sf.Eval(&engine.Request{Method: "GET", Path: p, Headers: map[string]string{}}, engine.PhaseRequest)
		if err != nil || (got == engine.True) != want {
			t.Errorf("%s: %v %v", p, got, err)
		}
	}
}

// A rule reads what was learned of the host's traffic as anomaly.*; with
// the signal off it is empty, and the rule loads and matches nothing.
func TestAnomalyFields(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `anomaly.route && "network" in anomaly.new && "requests" in anomaly.metrics && anomaly.host`,
		Action: "challenge"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Path: "/login", Headers: map[string]string{}}
	if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.False {
		t.Fatalf("signal off: %v %v", got, err)
	}
	lit := &engine.Request{Path: "/login", Headers: map[string]string{}, // a request keeps its activation: a new one
		Anomaly: engine.AnomalyInfo{Host: true, Route: true, Metrics: []string{"requests"}, New: []string{"network"}}}
	if got, err := r.Eval(lit, engine.PhaseRequest); err != nil || got != engine.True {
		t.Fatalf("an anomaly: %v %v", got, err)
	}
}
