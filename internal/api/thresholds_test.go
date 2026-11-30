package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// scored is a decision the rules made: score points from one rule, and
// what they decided, with the reason the engine gives it.
func scored(id string, score int, action engine.Action, at time.Time, extra ...engine.Match) events.Event {
	ev := event(id, "203.0.113.9", "/", 0, action, 200)
	ev.Request.Time = at
	ev.Decision.Score = score
	ev.Decision.Matches = append([]engine.Match{{Rule: "some-rule", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: score}}, extra...)
	if action != engine.ActionAllow {
		ev.Decision.Reason = fmt.Sprintf("score %d >= %d", score, score)
	}
	return ev
}

// POST /v1/thresholds/preview says what the rules would decide over the
// last day's decisions with other thresholds than those that run;
// PUT /v1/thresholds writes them into tempeh.yaml and reloads.
func TestThresholds(t *testing.T) {
	e := setup(t)
	if th := e.a.Config().Thresholds; th.Tarpit != 50 || th.Block != 80 || th.Challenge != 0 {
		t.Fatalf("the test's thresholds: %+v", th)
	}
	now := time.Now()
	room := scored("f", 75, engine.ActionChallenge, now.Add(-time.Minute))
	room.Decision.Reason = "waiting room: ticket 3, 1 ahead" // decided past the rules: left out
	ruled := scored("r", 10, engine.ActionBlock, now.Add(-time.Minute), engine.Match{Rule: "block-rule", Mode: engine.ModeEnforce, Action: engine.ActionBlock})
	ruled.Decision.Reason = "block-rule" // a rule's own action: stays
	for _, ev := range []events.Event{
		scored("old", 60, engine.ActionTarpit, now.Add(-25*time.Hour)), // over a day old: left out
		scored("a", 20, engine.ActionAllow, now.Add(-3*time.Hour)),     // stays
		scored("b", 45, engine.ActionAllow, now.Add(-2*time.Hour)),     // allow -> challenge at 40
		scored("c", 60, engine.ActionTarpit, now.Add(-time.Hour)),      // stays
		scored("d", 75, engine.ActionTarpit, now.Add(-time.Hour)),      // tarpit -> block at 70
		scored("e", 46, engine.ActionAllow, now.Add(-time.Minute)),     // allow -> challenge
		room, ruled,
		// Blocked under older thresholds (block 40): allow with those that run, a challenge with the new.
		scored("h", 45, engine.ActionBlock, now.Add(-30*time.Second)),
		scored("g", 75, engine.ActionTarpit, now, engine.Match{Rule: "x", Mode: engine.ModeShadow, Action: engine.ActionBlock}), // shadow decides nothing
	} {
		e.a.Edge.Events.Record(ev)
	}
	body, _ := json.Marshal(engine.Thresholds{Challenge: 40, Tarpit: 50, Block: 70})
	var p ThresholdsPreview
	if code := e.call("POST", "/v1/thresholds/preview", "reader", body, &p); code != 200 {
		t.Fatalf("preview: %d", code)
	}
	if p.Checked != 8 || p.Changed != 5 || len(p.Shifts) != 2 || p.Now.Block != 80 || p.Proposed.Block != 70 {
		t.Fatalf("%+v", p)
	}
	if s := p.Shifts[0]; s.From != engine.ActionAllow || s.To != engine.ActionChallenge || s.Count != 3 || s.Samples[0] != "h" {
		t.Errorf("first %+v", s)
	}
	if s := p.Shifts[1]; s.From != engine.ActionTarpit || s.To != engine.ActionBlock || s.Count != 2 {
		t.Errorf("second %+v", s)
	}

	for name, th := range map[string]engine.Thresholds{
		"no block":               {Tarpit: 50},
		"tarpit at block":        {Tarpit: 80, Block: 80},
		"challenge above tarpit": {Challenge: 60, Tarpit: 50, Block: 80},
		"challenge at block":     {Challenge: 80, Block: 80},
		"negative":               {Challenge: -1, Tarpit: 50, Block: 80},
		"past the bound":         {Block: maxThreshold + 1},
	} {
		b, _ := json.Marshal(th)
		if code := e.call("POST", "/v1/thresholds/preview", "reader", b, nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}

	// Saving: a writer's, into the file.
	path := withConfigFile(t, e)
	if code := e.call("PUT", "/v1/thresholds", "reader", body, nil); code != 403 {
		t.Errorf("a reader saved: %d", code)
	}
	var got engine.Thresholds
	if code := e.call("PUT", "/v1/thresholds", "admin", body, &got); code != 200 || got != (engine.Thresholds{Challenge: 40, Tarpit: 50, Block: 70}) {
		t.Fatalf("save: %d %+v", code, got)
	}
	fileHas(t, path, "thresholds:\n  challenge: 40\n  tarpit: 50\n  block: 70\n")
	if th := e.a.Edge.Engine.Rules().Thresholds; th.Block != 70 || th.Challenge != 40 {
		t.Errorf("the rules run with %+v", th)
	}
	// Off again: a challenge of 0 is written.
	off, _ := json.Marshal(engine.Thresholds{Tarpit: 55, Block: 70})
	if code := e.call("PUT", "/v1/thresholds", "admin", off, nil); code != 200 {
		t.Fatalf("challenge off: %d", code)
	}
	fileHas(t, path, "  challenge: 0\n  tarpit: 55\n")
}

// The dashboard: an admin previews and saves, from the page only.
func TestThresholdsDashboard(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	body := `{"challenge":30,"tarpit":50,"block":80}`
	if code, b := c.do("POST", "/api/thresholds/preview", body, nil); code != 200 {
		t.Fatalf("preview: %d %s", code, b)
	}
	if code, _ := c.do("PUT", "/api/thresholds", body, func(r *http.Request) { r.Header.Del(actionHeader) }); code != 403 {
		t.Errorf("without the page's header: %d", code)
	}
	if code, b := c.do("PUT", "/api/thresholds", body, nil); code != 200 {
		t.Fatalf("save: %d %s", code, b)
	}
	fileHas(t, path, "  challenge: 30\n")
}
