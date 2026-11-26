package rollout

import (
	"fmt"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

var th = engine.Thresholds{Block: 80, Tarpit: 50} // a visitor scores under 25

var now = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func ledger() *Ledger {
	l := New()
	l.now = func() time.Time { return now }
	return l
}

// ev is a decision: what was done, its status and score, its matches.
func ev(id, ip string, action engine.Action, status, score int, matches ...engine.Match) *events.Event {
	e := &events.Event{}
	e.Request = engine.Request{ID: id, Time: now.Add(-time.Minute), ClientIP: ip, Method: "GET", Host: "shop.example.com", Path: "/p", Status: status}
	e.Decision = engine.Decision{Action: action, Score: score, Matches: matches}
	e.Decision.ShadowScore = score
	for _, m := range matches {
		if m.Mode == engine.ModeShadow {
			e.Decision.ShadowScore += m.Score
		}
	}
	return e
}

func shadow(rule string, action engine.Action, score int) engine.Match {
	return engine.Match{Rule: rule, Mode: engine.ModeShadow, Action: action, Score: score, Source: "policy"}
}

func enforced(rule string, action engine.Action, score int) engine.Match {
	return engine.Match{Rule: rule, Mode: engine.ModeEnforce, Action: action, Score: score, Source: "policy"}
}

func TestCategories(t *testing.T) {
	l := ledger()
	// A block rule on what was let through, a visitor's: stopped, a visitor.
	l.Observe(ev("v1", "203.0.113.1", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0)), th)
	// The same visitor again counts once among the clients.
	l.Observe(ev("v2", "203.0.113.1", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0)), th)
	// Stopped by an enforced rule anyway.
	l.Observe(ev("a1", "198.51.100.1", engine.ActionBlock, 403, 0, enforced("x", engine.ActionBlock, 0), shadow("r", engine.ActionBlock, 0)), th)
	// A 404: stopped, but no visitor's (the site did not serve it).
	l.Observe(ev("s1", "198.51.100.2", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0)), th)
	// Another rule in shadow finds it suspicious too: no visitor.
	l.Observe(ev("s2", "198.51.100.3", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0), shadow("y", engine.ActionChallenge, 0)), th)
	// A verified bot.
	b := ev("b1", "66.249.66.1", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0))
	b.Request.Client.BotVerified = true
	l.Observe(b, th)
	c := l.Check("r")
	if c.Hits != 6 || c.Stopped != 5 || c.Already != 1 || c.Visitors != 2 || c.VisitorsSeen != 1 || c.VerifiedBots != 1 || c.Actions["block"] != 5 {
		t.Fatalf("%+v", c)
	}
	if c.Verdict != VerifiedBots || len(c.Examples) != 3 || c.Examples[0].Kind == "" || c.Hosts[0].Key != "shop.example.com" {
		t.Errorf("verdict %s, examples %+v, hosts %+v", c.Verdict, c.Examples, c.Hosts)
	}
	if c.Days[0].Day != "2026-11-26" || c.Days[0].Hits != 6 {
		t.Errorf("days %+v", c.Days)
	}
}

// A score rule stops only where its points reach a threshold, with the
// request's enforced rules.
func TestScoreRule(t *testing.T) {
	l := ledger()
	l.Observe(ev("low", "203.0.113.1", engine.ActionAllow, 200, 10, enforced("e", engine.ActionScore, 10), shadow("s", engine.ActionScore, 20)), th)
	l.Observe(ev("high", "203.0.113.2", engine.ActionAllow, 200, 40, enforced("e", engine.ActionScore, 40), shadow("s", engine.ActionScore, 20)), th)
	c := l.Check("s")
	if c.Hits != 2 || c.Stopped != 1 || c.Actions["tarpit"] != 1 || c.Visitors != 0 { // 60 >= tarpit; the 40 is no visitor's
		t.Fatalf("%+v", c)
	}
	// What only ever scored below every threshold changes nothing.
	l.Observe(ev("low2", "203.0.113.3", engine.ActionAllow, 200, 0, shadow("t", engine.ActionScore, 5)), th)
	if v := l.Check("t").Verdict; v != NoEffect {
		t.Errorf("a score that decides nothing: %s", v)
	}
	// An enforced allow keeps it allowed.
	l.Observe(ev("ok", "203.0.113.4", engine.ActionAllow, 200, 0, enforced("trusted", engine.ActionAllow, 0), shadow("u", engine.ActionBlock, 0)), th)
	if c := l.Check("u"); c.Stopped != 0 || c.Verdict != NoEffect {
		t.Errorf("an allowed request: %+v", c)
	}
}

func TestVerdicts(t *testing.T) {
	l := ledger()
	for i := range 200 {
		l.Observe(ev(fmt.Sprint("s", i), "198.51.100.9", engine.ActionAllow, 404, 0, shadow("safe", engine.ActionBlock, 0)), th)
		l.Observe(ev(fmt.Sprint("c", i), "198.51.100.9", engine.ActionAllow, 404, 0, shadow("careful", engine.ActionBlock, 0)), th)
	}
	l.Observe(ev("v", "203.0.113.1", engine.ActionAllow, 200, 0, shadow("careful", engine.ActionBlock, 0)), th)
	for i := range 3 {
		l.Observe(ev(fmt.Sprint("w", i), fmt.Sprint("203.0.113.", i), engine.ActionAllow, 200, 0, shadow("visitors", engine.ActionBlock, 0)), th)
	}
	// An allow rule in shadow on what was stopped.
	l.Observe(ev("x", "198.51.100.1", engine.ActionBlock, 403, 90, enforced("e", engine.ActionBlock, 0), shadow("allow", engine.ActionAllow, 0)), th)
	// A rule on the response: it scores the client's next requests.
	r := ev("r", "203.0.113.7", engine.ActionAllow, 200, 0)
	r.ResponseMatches = []engine.Match{shadow("resp", engine.ActionScore, 30)}
	l.Observe(r, th)
	for rule, want := range map[string]string{"safe": Safe, "careful": Careful, "visitors": Visitors, "allow": LetsThrough, "resp": Visitors, "none": NoData} {
		if got := l.Check(rule).Verdict; got != want {
			t.Errorf("%s: %s, want %s", rule, got, want)
		}
	}
	if c := l.Check("resp"); c.Later != 1 || c.Stopped != 0 {
		t.Errorf("response rule: %+v", c)
	}
}

// A week, no more: an older decision is not counted, and Forget lets the
// days past it go.
func TestWeek(t *testing.T) {
	l := ledger()
	old := ev("o", "203.0.113.1", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0))
	old.Request.Time = now.AddDate(0, 0, -Days)
	l.Observe(old, th)
	edge := ev("e", "203.0.113.1", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0))
	edge.Request.Time = now.AddDate(0, 0, -(Days - 1))
	l.Observe(edge, th)
	if c := l.Check("r"); c.Hits != 1 || len(c.Days) != 1 {
		t.Fatalf("%+v", c)
	}
	now = now.AddDate(0, 0, 1)
	defer func() { now = now.AddDate(0, 0, -1) }()
	l.Forget()
	if c := l.Check("r"); c.Hits != 0 || c.Verdict != NoData {
		t.Errorf("after a day: %+v", c)
	}
}

// Kept and restored, a ledger counts on; the decisions a restart replays,
// counted before, are left out.
func TestRestore(t *testing.T) {
	a := ledger()
	first := ev("1", "203.0.113.1", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0))
	a.Observe(first, th)
	data, err := a.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	b := ledger()
	if err := b.Restore(data); err != nil {
		t.Fatal(err)
	}
	b.Observe(first, th) // the replay
	later := ev("2", "203.0.113.1", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0))
	later.Request.Time = first.Request.Time.Add(time.Second)
	b.Observe(later, th)
	if c := b.Check("r"); c.Hits != 2 {
		t.Fatalf("restored: %+v", c)
	}
	// An older ledger does not replace a newer one.
	if err := b.Restore(data); err != nil || b.Check("r").Hits != 2 {
		t.Errorf("an older snapshot replaced it: %v", err)
	}
	for _, bad := range [][]byte{nil, []byte("not gzip")} {
		if err := ledger().Restore(bad); err == nil {
			t.Errorf("%q restored", bad)
		}
	}
}
