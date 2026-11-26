package api

import (
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/rollout"
)

// A rule in shadow lists what it would have done enforced; one enforced
// has nothing of it.
func TestRulesIfEnforced(t *testing.T) {
	e := setup(t)
	e.a.Edge.Rollout = rollout.New()
	ev := &events.Event{}
	ev.Request = engine.Request{ID: "r1", Time: time.Now(), ClientIP: "203.0.113.7", Method: "GET", Host: "shop.example.com", Path: "/", Status: 200}
	ev.Decision = engine.Decision{Action: engine.ActionAllow,
		Matches: []engine.Match{{Rule: "ai-training-crawlers", Mode: engine.ModeShadow, Action: engine.ActionBlock, Source: "policy"}}}
	e.a.Edge.Rollout.Observe(ev, e.a.Edge.Engine.Rules().Thresholds)
	var rules []RuleView
	if code := e.call("GET", "/v1/rules?source=policy", "reader", nil, &rules); code != 200 {
		t.Fatalf("%d", code)
	}
	var shadowed, enforced *RuleView
	for i := range rules {
		switch {
		case rules[i].ID == "ai-training-crawlers":
			shadowed = &rules[i]
		case rules[i].Mode == engine.ModeEnforce && enforced == nil:
			enforced = &rules[i]
		}
	}
	if shadowed == nil || shadowed.IfEnforced == nil || shadowed.IfEnforced.Hits != 1 || shadowed.IfEnforced.Stopped != 1 ||
		shadowed.IfEnforced.Visitors != 1 || shadowed.IfEnforced.Verdict != rollout.Visitors {
		t.Fatalf("the rule in shadow: %+v", shadowed)
	}
	if enforced == nil || enforced.IfEnforced != nil {
		t.Errorf("an enforced rule: %+v", enforced)
	}
}
