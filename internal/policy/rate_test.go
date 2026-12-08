package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

func rated(t *testing.T, s Spec, file string) engine.Rule {
	t.Helper()
	r, err := Compile(s, file)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRate(t *testing.T) {
	r := rated(t, Spec{ID: "login", When: `req.path == "/login"`, Action: "block", Rate: &Rate{Limit: 3, Window: time.Minute}}, "")
	start := time.Unix(1_700_000_040, 0)
	ask := func(ip, path string, at time.Time) bool {
		res, err := r.Eval(&engine.Request{ClientIP: ip, Path: path, Time: at}, engine.PhaseRequest)
		if err != nil {
			t.Fatal(err)
		}
		return res == engine.True
	}
	for i := range 3 {
		if ask("203.0.113.1", "/login", start) {
			t.Errorf("request %d is within the limit", i+1)
		}
	}
	if !ask("203.0.113.1", "/login", start) {
		t.Error("the fourth is one too many")
	}
	// Others have their own count, and what doesn't match isn't counted.
	if ask("203.0.113.2", "/login", start) {
		t.Error("another client")
	}
	for range 10 {
		if ask("203.0.113.3", "/other", start) {
			t.Error("another path")
		}
	}
	if ask("203.0.113.3", "/login", start) {
		t.Error("a path that doesn't match was counted")
	}
	// An IPv6 client is its /64, however it picks its address.
	for i, ip := range []string{"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2::3"} {
		if ask(ip, "/login", start) {
			t.Errorf("v6 %d", i)
		}
	}
	if !ask("2001:db8:1:2::4", "/login", start) {
		t.Error("a new address in the same /64 got a new count")
	}
	// The count fades: half a window on, half of the last one still counts.
	if ask("203.0.113.1", "/login", start.Add(2*time.Minute+time.Second)) {
		t.Error("the window has passed")
	}
}

func TestRateBy(t *testing.T) {
	r := rated(t, Spec{ID: "paths", When: `true`, Action: "block", Rate: &Rate{Limit: 1, By: `req.path`}}, "")
	now := time.Unix(1_700_000_000, 0)
	ask := func(ip, path string) engine.Tri {
		res, _ := r.Eval(&engine.Request{ClientIP: ip, Path: path, Time: now}, engine.PhaseRequest)
		return res
	}
	ask("203.0.113.1", "/a")
	if ask("203.0.113.2", "/a") != engine.True {
		t.Error("the same path from another client counts too")
	}
	if ask("203.0.113.1", "/b") == engine.True {
		t.Error("another path is another count")
	}
	// A long key is kept short, and still counts as itself.
	long := "/" + strings.Repeat("x", 60_000)
	ask("203.0.113.1", long)
	if ask("203.0.113.2", long) != engine.True {
		t.Error("a long path was not counted")
	}
	if ask("203.0.113.1", long+"y") == engine.True {
		t.Error("two long paths shared a count")
	}
	for k := range r.(*rule).rate.counter.keys {
		if len(k) > 64 {
			t.Fatalf("a key of %d bytes is kept", len(k))
		}
	}
}

func TestRateChecks(t *testing.T) {
	for name, s := range map[string]Spec{
		"no limit":  {ID: "a", When: "true", Rate: &Rate{}},
		"negative":  {ID: "a", When: "true", Rate: &Rate{Limit: -1}},
		"too long":  {ID: "a", When: "true", Rate: &Rate{Limit: 1, Window: 25 * time.Hour}},
		"too short": {ID: "a", When: "true", Rate: &Rate{Limit: 1, Window: time.Millisecond}},
		"bad by":    {ID: "a", When: "true", Rate: &Rate{Limit: 1, By: "req.("}},
	} {
		if _, err := Compile(s, ""); err == nil {
			t.Errorf("%s passed", name)
		}
	}
}

// A reload builds the rule anew, and the count goes on.
func TestRateSurvivesReload(t *testing.T) {
	s := Spec{ID: "kept", When: "true", Rate: &Rate{Limit: 1}}
	now := time.Unix(1_700_000_000, 0)
	req := &engine.Request{ClientIP: "203.0.113.1", Time: now}
	rated(t, s, "/etc/p.yaml").Eval(req, engine.PhaseRequest)
	res, _ := rated(t, s, "/etc/p.yaml").Eval(&engine.Request{ClientIP: "203.0.113.1", Time: now}, engine.PhaseRequest)
	if res != engine.True {
		t.Error("the count was lost")
	}
	if rated(t, s, "/etc/p.yaml").Meta().Rate != "1 per 1m0s" {
		t.Errorf("%q", rated(t, s, "/etc/p.yaml").Meta().Rate)
	}
}

// The rule tester's made-up requests are judged by the live counts and add
// nothing to them: a dashboard viewer can't use the tester to push real
// visitors over a limit.
func TestRateDryRun(t *testing.T) {
	r := rated(t, Spec{ID: "logins", When: `true`, Action: "block", Rate: &Rate{Limit: 1, By: `req.path`}}, "live.yaml")
	now := time.Unix(1_700_000_000, 0)
	ask := func(dry bool) engine.Tri {
		res, _ := r.Eval(&engine.Request{ClientIP: "203.0.113.1", Path: "/login", Time: now, DryRun: dry}, engine.PhaseRequest)
		return res
	}
	for range 5 {
		if ask(true) == engine.True {
			t.Fatal("a probe was over the limit before anyone came")
		}
	}
	if ask(false) == engine.True {
		t.Fatal("the probes counted: the first real visitor is over the limit")
	}
	if ask(true) != engine.True {
		t.Fatal("a probe doesn't see the live count")
	}
}

// What an allow rule trusts counts toward no limit: trusted CI traffic on a
// path does not push everyone else on it over.
func TestRateUncounted(t *testing.T) {
	r := rated(t, Spec{ID: "busy", When: `true`, Action: "block", Rate: &Rate{Limit: 1, By: `req.path`}}, "live.yaml")
	now := time.Unix(1_700_000_000, 0)
	for range 5 {
		if res, _ := r.Eval(&engine.Request{ClientIP: "203.0.113.1", Path: "/build", Time: now, Uncounted: true}, engine.PhaseRequest); res == engine.True {
			t.Fatal("trusted requests counted")
		}
	}
	if res, _ := r.Eval(&engine.Request{ClientIP: "198.51.100.1", Path: "/build", Time: now}, engine.PhaseRequest); res == engine.True {
		t.Fatal("the first other client is over the limit")
	}
}

// A request the rules judge again (a gRPC call on its first messages) is
// counted once: where the first judgement counted it, the rate holds as
// it stands with it; where its condition held only the second time (on
// the body), it is counted then, and on no later turn again.
func TestRateJudgedAgain(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	r := rated(t, Spec{ID: "again-busy", When: `true`, Action: "block", Rate: &Rate{Limit: 2}}, "again.yaml")
	for i := range 3 {
		req := &engine.Request{ClientIP: "203.0.113.1", Path: "/x", Time: now}
		first, _ := r.Eval(req, engine.PhaseRequest)
		again := req.Snapshot()
		for turn := range 3 {
			if res, _ := r.Eval(&again, engine.PhaseRequest); res != first {
				t.Fatalf("request %d, turn %d: %v judged again, %v the first time", i+1, turn+1, res, first)
			}
		}
		if want := i == 2; (first == engine.True) != want {
			t.Fatalf("request %d: over the limit %v, want %v", i+1, first == engine.True, want)
		}
	}

	body := rated(t, Spec{ID: "again-secret", When: `body.text.contains("secret")`, Action: "block", Rate: &Rate{Limit: 2}}, "again.yaml")
	for i := range 4 {
		req := &engine.Request{ClientIP: "203.0.113.2", Path: "/x", Time: now}
		if res, _ := body.Eval(req, engine.PhaseRequest); res != engine.False {
			t.Fatalf("call %d: over the limit before its body", i+1)
		}
		again := req.Snapshot()
		var res engine.Tri
		for range 3 {
			again.SetBodyText([]byte("a secret"), "")
			res, _ = body.Eval(&again, engine.PhaseRequest)
		}
		if want := i >= 2; (res == engine.True) != want {
			t.Fatalf("call %d: over the limit %v, want %v", i+1, res == engine.True, want)
		}
	}
}
