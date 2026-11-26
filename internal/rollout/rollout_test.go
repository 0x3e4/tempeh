package rollout

import (
	"bytes"
	"compress/gzip"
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

// stub is a rule of the set the ledger counts by: its version is all it
// is asked for.
type stub struct{ m engine.Meta }

func (s *stub) Meta() *engine.Meta                                     { return &s.m }
func (s *stub) Eval(*engine.Request, engine.Phase) (engine.Tri, error) { return engine.False, nil }

func ruleSet(def string, ids ...string) *engine.RuleSet {
	var rules []engine.Rule
	for _, id := range ids {
		rules = append(rules, &stub{engine.Meta{ID: id, Source: "policy", Mode: engine.ModeShadow, Def: def}})
	}
	return engine.NewRuleSet(rules, th)
}

var rs = ruleSet("v1", "r", "y", "s", "t", "u", "safe", "careful", "visitors", "allow", "resp", "resp0", "respch")

func check(l *Ledger, id string) Check {
	v, _ := rs.Version(id)
	return l.Check(id, v)
}

// A challenge the visitor solved before (a clearance) lets it through, and
// only a challenge: a block rule in shadow would have stopped it.
func TestClearance(t *testing.T) {
	l := ledger()
	attack := engine.Match{Rule: "under-attack", Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionChallenge, Phase: "request"}
	cleared := engine.Match{Rule: "challenge.clearance", Source: "challenge", Mode: engine.ModeEnforce, Action: engine.ActionAllow, Phase: "request"}
	l.Observe(ev("c", "203.0.113.1", engine.ActionAllow, 200, 0, attack, cleared, shadow("r", engine.ActionBlock, 0)), rs)
	// A challenge rule in shadow on the same: the clearance spares it.
	l.Observe(ev("c2", "203.0.113.2", engine.ActionAllow, 200, 0, attack, cleared, shadow("y", engine.ActionChallenge, 0)), rs)
	if c := check(l, "r"); c.Stopped != 1 || c.Visitors != 1 || c.Verdict != Visitors {
		t.Errorf("a block past a clearance: %+v", c)
	}
	if c := check(l, "y"); c.Stopped != 0 || c.Verdict != NoEffect {
		t.Errorf("a challenge past a clearance: %+v", c)
	}
}

// What the edge adds after the rules is not of them: a ban for a repeat
// offender, on the response, does not stop the request; a body limit
// that did is nothing an allow rule undoes.
func TestEdgeMatches(t *testing.T) {
	l := ledger()
	offender := engine.Match{Rule: "state.offender_ban", Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Phase: "response"}
	l.Observe(ev("o", "198.51.100.1", engine.ActionAllow, 404, 0, offender, shadow("r", engine.ActionBlock, 0)), rs)
	if c := check(l, "r"); c.Stopped != 1 || c.Already != 0 {
		t.Errorf("past an offender ban: %+v", c)
	}
	limit := engine.Match{Rule: "limits.body.size", Source: "limit", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Phase: "request"}
	l.Observe(ev("b", "198.51.100.2", engine.ActionBlock, 413, 0, limit, shadow("allow", engine.ActionAllow, 0)), rs)
	if c := check(l, "allow"); c.Allowed != 0 || c.Verdict == LetsThrough {
		t.Errorf("an allow rule past a body limit: %+v", c)
	}
	// A limit in shadow has no ledger.
	l.Observe(ev("m", "198.51.100.3", engine.ActionAllow, 200, 0,
		engine.Match{Rule: "limits.body.size", Source: "limit", Mode: engine.ModeShadow, Action: engine.ActionBlock}), rs)
	if len(l.rules) != 2 {
		t.Errorf("ledgers %v", l.rules)
	}
}

// During a bypass the rules that would have stopped a request are still
// among its matches: a rule in shadow there adds nothing.
func TestBypass(t *testing.T) {
	l := ledger()
	e := ev("p", "198.51.100.1", engine.ActionAllow, 200, 0, enforced("x", engine.ActionBlock, 0), shadow("r", engine.ActionBlock, 0))
	e.Decision.ShadowAction = engine.ActionBlock
	l.Observe(e, rs)
	if c := check(l, "r"); c.Already != 1 || c.Stopped != 0 || c.Verdict != NoEffect {
		t.Errorf("%+v", c)
	}
}

// A rule edited starts over; one only switched in mode does not.
func TestEdited(t *testing.T) {
	l := ledger()
	l.Observe(ev("1", "203.0.113.1", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0)), rs)
	edited := ruleSet("v2", "r")
	v, _ := edited.Version("r")
	if c := l.Check("r", v); c.Verdict != NoData || c.Hits != 0 {
		t.Errorf("the edited rule shows the old week: %+v", c)
	}
	l.Observe(ev("2", "198.51.100.1", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0)), edited)
	if c := l.Check("r", v); c.Hits != 1 || c.Verdict != Safe {
		t.Errorf("after the edit: %+v", c)
	}
	same := ruleSet("v2", "r")
	same.Rules[0].Meta().Mode = engine.ModeEnforce
	if w, _ := same.Version("r"); w != v {
		t.Errorf("a mode changes the version")
	}
	// A rule the set does not hold (gone since) is not counted.
	l.Observe(ev("3", "198.51.100.1", engine.ActionAllow, 404, 0, shadow("gone", engine.ActionBlock, 0)), rs)
	if _, ok := l.rules["gone"]; ok {
		t.Errorf("a rule gone got a ledger")
	}
}

func TestCategories(t *testing.T) {
	l := ledger()
	// A block rule on what was let through, a visitor's: stopped, a visitor.
	l.Observe(ev("v1", "203.0.113.1", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0)), rs)
	// The same visitor again counts once among the clients.
	l.Observe(ev("v2", "203.0.113.1", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0)), rs)
	// Stopped by an enforced rule anyway.
	l.Observe(ev("a1", "198.51.100.1", engine.ActionBlock, 403, 0, enforced("x", engine.ActionBlock, 0), shadow("r", engine.ActionBlock, 0)), rs)
	// A 404: stopped, but no visitor's (the site did not serve it).
	l.Observe(ev("s1", "198.51.100.2", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0)), rs)
	// Another rule in shadow finds it suspicious too: no visitor.
	l.Observe(ev("s2", "198.51.100.3", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0), shadow("y", engine.ActionChallenge, 0)), rs)
	// A verified bot.
	b := ev("b1", "66.249.66.1", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0))
	b.Request.Client.BotVerified = true
	l.Observe(b, rs)
	c := check(l, "r")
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
	l.Observe(ev("low", "203.0.113.1", engine.ActionAllow, 200, 10, enforced("e", engine.ActionScore, 10), shadow("s", engine.ActionScore, 20)), rs)
	l.Observe(ev("high", "203.0.113.2", engine.ActionAllow, 200, 40, enforced("e", engine.ActionScore, 40), shadow("s", engine.ActionScore, 20)), rs)
	c := check(l, "s")
	if c.Hits != 2 || c.Stopped != 1 || c.Actions["tarpit"] != 1 || c.Visitors != 0 { // 60 >= tarpit; the 40 is no visitor's
		t.Fatalf("%+v", c)
	}
	// What only ever scored below every threshold changes nothing.
	l.Observe(ev("low2", "203.0.113.3", engine.ActionAllow, 200, 0, shadow("t", engine.ActionScore, 5)), rs)
	if v := check(l, "t").Verdict; v != NoEffect {
		t.Errorf("a score that decides nothing: %s", v)
	}
	// An enforced allow keeps it allowed.
	l.Observe(ev("ok", "203.0.113.4", engine.ActionAllow, 200, 0, enforced("trusted", engine.ActionAllow, 0), shadow("u", engine.ActionBlock, 0)), rs)
	if c := check(l, "u"); c.Stopped != 0 || c.Verdict != NoEffect {
		t.Errorf("an allowed request: %+v", c)
	}
}

func TestVerdicts(t *testing.T) {
	l := ledger()
	for i := range 200 {
		l.Observe(ev(fmt.Sprint("s", i), "198.51.100.9", engine.ActionAllow, 404, 0, shadow("safe", engine.ActionBlock, 0)), rs)
		l.Observe(ev(fmt.Sprint("c", i), "198.51.100.9", engine.ActionAllow, 404, 0, shadow("careful", engine.ActionBlock, 0)), rs)
	}
	l.Observe(ev("v", "203.0.113.1", engine.ActionAllow, 200, 0, shadow("careful", engine.ActionBlock, 0)), rs)
	for i := range 3 {
		l.Observe(ev(fmt.Sprint("w", i), fmt.Sprint("203.0.113.", i), engine.ActionAllow, 200, 0, shadow("visitors", engine.ActionBlock, 0)), rs)
	}
	// An allow rule in shadow on what was stopped.
	l.Observe(ev("x", "198.51.100.1", engine.ActionBlock, 403, 90, enforced("e", engine.ActionBlock, 0), shadow("allow", engine.ActionAllow, 0)), rs)
	// A rule on the response: it scores the client's next requests.
	r := ev("r", "203.0.113.7", engine.ActionAllow, 200, 0)
	r.ResponseMatches = []engine.Match{shadow("resp", engine.ActionScore, 30)}
	l.Observe(r, rs)
	// One on the response that holds nothing against the client (no score).
	r0 := ev("r0", "203.0.113.8", engine.ActionAllow, 200, 0)
	r0.ResponseMatches = []engine.Match{shadow("resp0", engine.ActionScore, 0)}
	l.Observe(r0, rs)
	// A challenge on the response with no challenge threshold holds nothing.
	rc := ev("rc", "203.0.113.9", engine.ActionAllow, 200, 0)
	rc.ResponseMatches = []engine.Match{shadow("respch", engine.ActionChallenge, 0)}
	l.Observe(rc, rs)
	for rule, want := range map[string]string{"safe": Safe, "careful": Careful, "visitors": Visitors, "allow": LetsThrough, "resp": Visitors, "resp0": NoEffect, "respch": NoEffect, "none": NoData} {
		if got := check(l, rule).Verdict; got != want {
			t.Errorf("%s: %s, want %s", rule, got, want)
		}
	}
	if c := check(l, "resp"); c.Later != 1 || c.Stopped != 0 {
		t.Errorf("response rule: %+v", c)
	}
}

// A week, no more: an older decision is not counted, and Forget lets the
// days past it go.
func TestWeek(t *testing.T) {
	l := ledger()
	old := ev("o", "203.0.113.1", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0))
	old.Request.Time = now.AddDate(0, 0, -Days)
	l.Observe(old, rs)
	edge := ev("e", "203.0.113.1", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0))
	edge.Request.Time = now.AddDate(0, 0, -(Days - 1))
	l.Observe(edge, rs)
	if c := check(l, "r"); c.Hits != 1 || len(c.Days) != 1 {
		t.Fatalf("%+v", c)
	}
	now = now.AddDate(0, 0, 1)
	defer func() { now = now.AddDate(0, 0, -1) }()
	l.Forget()
	if c := check(l, "r"); c.Hits != 0 || c.Verdict != NoData {
		t.Errorf("after a day: %+v", c)
	}
}

// Kept and restored, a ledger counts on; the decisions a restart replays,
// counted before, are left out.
func TestRestore(t *testing.T) {
	a := ledger()
	first := ev("1", "203.0.113.1", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0))
	a.Observe(first, rs)
	data, err := a.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	b := ledger()
	if err := b.Restore(data); err != nil {
		t.Fatal(err)
	}
	b.Observe(first, rs) // the replay
	later := ev("2", "203.0.113.1", engine.ActionAllow, 404, 0, shadow("r", engine.ActionBlock, 0))
	later.Request.Time = first.Request.Time.Add(time.Second)
	b.Observe(later, rs)
	if c := check(b, "r"); c.Hits != 2 {
		t.Fatalf("restored: %+v", c)
	}
	// An older ledger does not replace a newer one.
	if err := b.Restore(data); err != nil || check(b, "r").Hits != 2 {
		t.Errorf("an older snapshot replaced it: %v", err)
	}
	for _, bad := range [][]byte{nil, []byte("not gzip")} {
		if err := ledger().Restore(bad); err == nil {
			t.Errorf("%q restored", bad)
		}
	}
}

// A ledger kept before rules had versions is taken for the rules as they
// are; the key comes back with a ledger, so a visitor counts once.
func TestRestoreKeyAndVersion1(t *testing.T) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte(`{"version":1,"upto":"2026-11-26T11:00:00Z","rules":{"r":[{"day":"2026-11-26","hits":3,"stopped":3}]}}`))
	_ = zw.Close()
	l := ledger()
	if err := l.Restore(b.Bytes()); err != nil {
		t.Fatal(err)
	}
	if c := check(l, "r"); c.Hits != 3 || c.Verdict != Safe {
		t.Fatalf("version 1: %+v", c)
	}
	l.Observe(ev("v", "203.0.113.1", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0)), rs)
	if c := check(l, "r"); c.Hits != 4 || c.Visitors != 1 {
		t.Fatalf("counted on: %+v", c)
	}
	data, _ := l.Snapshot()
	m := ledger()
	if err := m.Restore(data); err != nil {
		t.Fatal(err)
	}
	later := ev("v2", "203.0.113.1", engine.ActionAllow, 200, 0, shadow("r", engine.ActionBlock, 0))
	later.Request.Time = now
	m.Observe(later, rs)
	if c := check(m, "r"); c.Visitors != 2 || c.VisitorsSeen != 1 {
		t.Errorf("the same visitor after a restart: %+v", c)
	}
}
