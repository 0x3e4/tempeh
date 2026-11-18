package api

import (
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

type metaRule struct{ m engine.Meta }

func (r *metaRule) Meta() *engine.Meta                                     { return &r.m }
func (r *metaRule) Eval(*engine.Request, engine.Phase) (engine.Tri, error) { return engine.False, nil }

// The status says when the labyrinth is in use, so the dashboard offers its
// filter: a rule that may send there (not one that is off), or a page of it
// served.
func TestStatusLabyrinth(t *testing.T) {
	e := setup(t)
	maze := func(mode engine.Mode) []engine.Rule {
		return []engine.Rule{&metaRule{engine.Meta{ID: "maze", Source: "policy", Action: engine.ActionLabyrinth, Mode: mode}},
			&metaRule{engine.Meta{ID: "other", Source: "policy", Action: engine.ActionBlock, Mode: engine.ModeEnforce}}}
	}
	status := func() Status {
		var s Status
		if code := e.call("GET", "/v1/status", "reader", nil, &s); code != 200 {
			t.Fatalf("status: %d", code)
		}
		return s
	}
	for _, c := range []struct {
		mode engine.Mode
		want bool
	}{{engine.ModeOff, false}, {engine.ModeShadow, true}, {engine.ModeEnforce, true}} {
		e.a.Edge.Engine.Swap(engine.NewRuleSet(maze(c.mode), engine.Thresholds{Tarpit: 50, Block: 80}))
		if got := status().Labyrinth; got != c.want {
			t.Errorf("labyrinth rule in %s: %v, want %v", c.mode, got, c.want)
		}
	}
	e.a.Edge.Engine.Swap(engine.NewRuleSet(maze(engine.ModeOff), engine.Thresholds{Tarpit: 50, Block: 80}))
	e.a.Edge.Counters.Labyrinth.Add(1)
	if s := status(); !s.Labyrinth || s.Counters["labyrinth"] != 1 {
		t.Errorf("a page served: %v, counters %v", s.Labyrinth, s.Counters)
	}
}
