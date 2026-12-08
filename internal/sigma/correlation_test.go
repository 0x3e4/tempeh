package sigma

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// loadLinked loads Sigma YAML (documents separated by ---) as a rule set
// would: every rule, then Link.
func loadLinked(t *testing.T, src string) (map[string]engine.Rule, []Issue) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "rules.yml")
	if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := Load([]string{f}, DefaultOptions())
	if len(rep.Failed) > 0 {
		t.Fatalf("failed: %+v", rep.Failed)
	}
	_, issues := Link(rep.Loaded)
	out := map[string]engine.Rule{}
	for _, r := range rep.Loaded {
		out[r.Meta().ID] = r
	}
	return out, issues
}

const loginRules = `title: WordPress login
id: base-login
name: wp_login
status: test
level: low
logsource: {category: webserver}
detection:
  sel: {cs-uri-stem|endswith: '/wp-login.php'}
  condition: sel
---
title: Login flood
id: corr-login
status: test
level: high
correlation:
  type: event_count
  rules: [wp_login]
  group-by: [c-ip]
  timespan: 1m
  condition: {gte: 3}
`

func from(ip, path string, t time.Time) *engine.Request {
	r := req("GET", path, "Mozilla/5.0")
	r.ClientIP, r.Time = ip, t
	return r
}

func TestEventCount(t *testing.T) {
	rules, issues := loadLinked(t, loginRules)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	corr, base := rules["corr-login"], rules["base-login"]
	// generate: false (the default): the counted rule scores nothing itself.
	if m := base.Meta(); m.Score != 0 || m.Action != engine.ActionScore {
		t.Errorf("base rule not quieted: %+v", m)
	}
	t0 := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	eval := func(r *engine.Request) engine.Tri {
		res, _ := corr.Eval(r, engine.PhaseRequest)
		return res
	}
	for i, want := range []engine.Tri{engine.False, engine.False, engine.True, engine.True} {
		if got := eval(from("203.0.113.7", "/wp-login.php", t0.Add(time.Duration(i)*time.Second))); got != want {
			t.Fatalf("attempt %d: %v, want %v", i+1, got, want)
		}
	}
	// Other pages are not counted; another client counts on its own.
	if eval(from("203.0.113.7", "/", t0.Add(5*time.Second))) != engine.False {
		t.Error("a request the rule does not match counts")
	}
	if eval(from("198.51.100.1", "/wp-login.php", t0.Add(5*time.Second))) != engine.False {
		t.Error("another client shares the count")
	}
	// After the timespan, it starts over.
	if eval(from("203.0.113.7", "/wp-login.php", t0.Add(2*time.Minute))) != engine.False {
		t.Error("counts outlive the timespan")
	}
	// A dry run (the rule tester) counts itself, and nothing stays.
	dry := from("192.0.2.9", "/wp-login.php", t0)
	dry.DryRun = true
	for range 5 {
		if eval(dry) != engine.False {
			t.Fatal("dry runs were kept")
		}
	}
	// So does a request an allow rule trusts.
	trusted := from("192.0.2.10", "/wp-login.php", t0)
	trusted.Uncounted = true
	for range 5 {
		if eval(trusted) != engine.False {
			t.Fatal("trusted requests were kept")
		}
	}

	// A request judged again (a gRPC call on its first messages) was
	// counted the first time: the count stands as it is with it.
	for i, want := range []engine.Tri{engine.False, engine.False, engine.True} {
		at := t0.Add(time.Duration(10+i) * time.Second)
		first := from("192.0.2.11", "/wp-login.php", at)
		if got := eval(first); got != want {
			t.Fatalf("judged again, attempt %d: %v, want %v", i+1, got, want)
		}
		re := first.Snapshot()
		for range 3 {
			re.SetBodyText([]byte("more"), "")
			if got := eval(&re); got != want {
				t.Fatalf("attempt %d judged again: %v, want %v", i+1, got, want)
			}
		}
	}

	// A reload that keeps the rule keeps its counts.
	again, _ := loadLinked(t, loginRules)
	c2 := again["corr-login"]
	if res, _ := c2.Eval(from("203.0.113.7", "/wp-login.php", t0.Add(2*time.Minute+time.Second)), engine.PhaseRequest); res != engine.False {
		t.Error("count after a reload")
	}
	if res, _ := c2.Eval(from("203.0.113.7", "/wp-login.php", t0.Add(2*time.Minute+2*time.Second)), engine.PhaseRequest); res != engine.True {
		t.Error("the reload lost the counts")
	}
}

func TestIPv6PerPrefix(t *testing.T) {
	rules, _ := loadLinked(t, strings.ReplaceAll(loginRules, "corr-login", "corr-login-v6"))
	corr := rules["corr-login-v6"]
	t0 := time.Date(2026, 11, 7, 13, 0, 0, 0, time.UTC)
	var res engine.Tri
	for i, ip := range []string{"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::9"} {
		res, _ = corr.Eval(from(ip, "/wp-login.php", t0.Add(time.Duration(i)*time.Second)), engine.PhaseRequest)
	}
	if res != engine.True {
		t.Error("addresses of one /64 are counted apart")
	}
}

func TestValueCount(t *testing.T) {
	rules, _ := loadLinked(t, `title: PHP files
id: base-php
name: php_probe
level: low
logsource: {category: webserver}
detection:
  sel: {cs-uri-stem|endswith: '.php'}
  condition: sel
---
title: Many PHP files
id: corr-php
level: high
generate: true
correlation:
  type: value_count
  rules: [base-php]
  group-by: [c-ip]
  timespan: 10m
  generate: true
  condition: {gte: 3, field: cs-uri-stem}
`)
	corr := rules["corr-php"]
	if rules["base-php"].Meta().Score == 0 {
		t.Error("generate: true quieted the rule")
	}
	t0 := time.Date(2026, 11, 7, 14, 0, 0, 0, time.UTC)
	var res engine.Tri
	for i, p := range []string{"/a.php", "/a.php", "/a.php", "/b.php"} {
		if res, _ = corr.Eval(from("203.0.113.8", p, t0.Add(time.Duration(i)*time.Second)), engine.PhaseRequest); res != engine.False {
			t.Fatalf("%s: matched with fewer than 3 distinct paths", p)
		}
	}
	if res, _ = corr.Eval(from("203.0.113.8", "/c.php", t0.Add(5*time.Second)), engine.PhaseRequest); res != engine.True {
		t.Error("3 distinct paths did not match")
	}
}

func TestTemporalOrdered(t *testing.T) {
	rules, _ := loadLinked(t, `title: Recon
id: recon
level: low
logsource: {category: webserver}
detection:
  sel: {cs-uri-stem|endswith: '/.git/config'}
  condition: sel
---
title: Exploit
id: exploit
level: low
logsource: {category: webserver}
detection:
  sel: {cs-uri-query|contains: 'cmd='}
  condition: sel
---
title: Recon then exploit
id: corr-chain
level: critical
correlation:
  type: temporal_ordered
  rules: [recon, exploit]
  group-by: [c-ip]
  timespan: 5m
`)
	corr := rules["corr-chain"]
	t0 := time.Date(2026, 11, 7, 15, 0, 0, 0, time.UTC)
	ev := func(ip, uri string, d time.Duration) engine.Tri {
		res, _ := corr.Eval(from(ip, uri, t0.Add(d)), engine.PhaseRequest)
		return res
	}
	// The wrong order does not match; the right one does.
	if ev("203.0.113.9", "/x?cmd=id", 0) != engine.False || ev("203.0.113.9", "/.git/config", time.Second) != engine.False {
		t.Error("exploit before recon matched")
	}
	if ev("203.0.113.9", "/x?cmd=id", 2*time.Second) != engine.True {
		t.Error("recon then exploit did not match")
	}
	// Too far apart.
	if ev("198.51.100.9", "/.git/config", 0) != engine.False || ev("198.51.100.9", "/x?cmd=id", 10*time.Minute) != engine.False {
		t.Error("matched beyond the timespan")
	}
}

// A counted rule that needs the response status defers the correlation,
// which counts once the status is in.
func TestCorrelationResponsePhase(t *testing.T) {
	rules, _ := loadLinked(t, `title: Failed login
id: failed
level: low
logsource: {category: webserver}
detection:
  sel: {cs-uri-stem: '/login', sc-status: 401}
  condition: sel
---
title: Stuffing
id: corr-stuffing
level: high
correlation:
  type: event_count
  rules: [failed]
  group-by: [c-ip]
  timespan: 5m
  condition: {gte: 2}
`)
	corr := rules["corr-stuffing"]
	t0 := time.Date(2026, 11, 7, 16, 0, 0, 0, time.UTC)
	var last engine.Tri
	for i := range 2 {
		r := from("203.0.113.10", "/login", t0.Add(time.Duration(i)*time.Second))
		if res, _ := corr.Eval(r, engine.PhaseRequest); res != engine.Unknown {
			t.Fatalf("request phase: %v, want unknown", res)
		}
		r.Status = 401
		last, _ = corr.Eval(r, engine.PhaseResponse)
	}
	if last != engine.True {
		t.Error("two failed logins did not match")
	}
}

func TestCorrelationIssues(t *testing.T) {
	_, issues := loadLinked(t, `title: Nothing to count
id: corr-orphan
level: high
correlation:
  type: event_count
  rules: [no_such_rule]
  timespan: 1m
  condition: {gte: 1}
`)
	if len(issues) != 1 || !strings.Contains(issues[0].Reason, "no_such_rule") {
		t.Errorf("issues %+v", issues)
	}
	for name, src := range map[string]string{
		"type":      "type: event_sum\n  rules: [a]\n  timespan: 1m\n  condition: {gte: 1}",
		"timespan":  "type: event_count\n  rules: [a]\n  timespan: 5x\n  condition: {gte: 1}",
		"condition": "type: event_count\n  rules: [a]\n  timespan: 1m",
		"field":     "type: value_count\n  rules: [a]\n  timespan: 1m\n  condition: {gte: 2}",
		"group-by":  "type: event_count\n  rules: [a]\n  group-by: [no-such-field]\n  timespan: 1m\n  condition: {gte: 1}",
	} {
		if _, err := Compile([]byte("title: x\nid: x\ncorrelation:\n  "+src+"\n"), DefaultOptions()); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
}

func TestParseTimespan(t *testing.T) {
	for s, want := range map[string]time.Duration{"30s": 30 * time.Second, "5m": 5 * time.Minute, "2h": 2 * time.Hour, "1d": 24 * time.Hour} {
		if got, err := parseTimespan(s); err != nil || got != want {
			t.Errorf("%s: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "5", "m", "0m", "-1m", "8d", "1w"} {
		if _, err := parseTimespan(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
}

// With pseudonyms, a group-by value other than the client's address goes
// through GroupText too: a field mapped to a header that carries an
// address (x-real-ip) must not put the address into the shared counts.
func TestGroupTextAppliesToOtherFields(t *testing.T) {
	GroupText = func(string) string { return "ip-same" }
	defer func() { GroupText = nil }()
	src := strings.ReplaceAll(strings.ReplaceAll(loginRules, "corr-login", "corr-login-ua"), "group-by: [c-ip]", "group-by: [cs-user-agent]")
	rules, _ := loadLinked(t, src)
	corr := rules["corr-login-ua"]
	t0 := time.Date(2026, 11, 7, 13, 0, 0, 0, time.UTC)
	var res engine.Tri
	for i := range 3 {
		r := from("192.0.2.1", "/wp-login.php", t0.Add(time.Duration(i)*time.Second))
		r.Headers["user-agent"] = "agent " + string(rune('a'+i))
		res, _ = corr.Eval(r, engine.PhaseRequest)
	}
	if res != engine.True {
		t.Error("GroupText not applied to a group-by value")
	}
}
