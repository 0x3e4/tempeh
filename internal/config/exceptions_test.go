package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

// rule_exceptions take a rule's matches where they hold, policy rules and
// Sigma rules alike; a broken one is refused at load, one of a rule that
// is not there is a warning, and one on the response for a rule done
// before it an error that leaves it out.
func TestRuleExceptions(t *testing.T) {
	dir := t.TempDir()
	rules := `rules:
  - id: keyword
    when: req.path.contains(".git/")
    score: 30
  - id: answered
    phase: response
    when: resp.status == 200
    score: 10
`
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := func(ex string) string {
		return fmt.Sprintf("policies: [%s]\nsigma: {paths: []}\nrule_exceptions:\n%s", dir, ex)
	}

	if _, err := loadYAML(t, cfg("  keyword:\n    - when: req.host ==\n")); err == nil || !strings.Contains(err.Error(), "rule_exceptions.keyword[0]") {
		t.Errorf("a broken exception: %v", err)
	}
	if _, err := loadYAML(t, cfg("  keyword:\n    - when: req.host == 'x'\n      note: "+strings.Repeat("x", 201)+"\n")); err == nil {
		t.Error("a note past 200 characters")
	}

	c, err := loadYAML(t, cfg(`  keyword:
    - when: req.host == "git.example.com"
      note: our git server
    - when: resp.status == 200
  answered:
    - when: resp.status == 200 && req.host == "git.example.com"
  gone:
    - when: "true"
`))
	if err != nil {
		t.Fatal(err)
	}
	rs, d := c.BuildRules(nil, nil)
	if len(d.PolicyErrors) != 1 || !strings.Contains(d.PolicyErrors[0].Error(), "rule_exceptions.keyword[1]: reads resp") {
		t.Errorf("errors: %v", d.PolicyErrors)
	}
	if !strings.Contains(strings.Join(d.PolicyWarnings, "\n"), "rule_exceptions.gone[0]: no rule has this id") {
		t.Errorf("warnings: %v", d.PolicyWarnings)
	}
	req := &engine.Request{Host: "git.example.com", Path: "/team/app.git/info/refs"}
	dec := rs.Evaluate(req)
	if dec.Score != 0 || len(dec.Matches) != 1 || dec.Matches[0].Exception != "our git server" {
		t.Errorf("on the git server: %+v", dec)
	}
	req.Status = 200
	if ms, penalty := rs.EvaluateResponse(req, &dec); len(ms) != 1 || !ms[0].Overruled || penalty != 0 {
		t.Errorf("after the response: %+v %v", ms, penalty)
	}
	if dec := rs.Evaluate(&engine.Request{Host: "shop.example.com", Path: "/team/app.git/info/refs"}); dec.Score != 30 {
		t.Errorf("elsewhere: %+v", dec)
	}
}

// An exception that reads the response, in either form, is refused for
// a rule done before it.
func TestExceptionReadsResp(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte("rules:\n  - id: keyword\n    when: \"true\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, when := range []string{`resp.status != 200`, `resp["status"] != 200`, `has(resp.status)`} {
		c, err := loadYAML(t, fmt.Sprintf("policies: [%s]\nsigma: {paths: []}\nrule_exceptions:\n  keyword:\n    - when: '%s'\n", dir, when))
		if err != nil {
			t.Fatal(err)
		}
		if _, d := c.BuildRules(nil, nil); len(d.PolicyErrors) != 1 {
			t.Errorf("%s: %v", when, d.PolicyErrors)
		}
	}
}
