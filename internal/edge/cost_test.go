package edge

import (
	"fmt"
	"testing"

	"github.com/0x3e4/tempeh/internal/events"
)

// Fixed costs apply up front; learned ones once the host has a measure:
// a page that takes the upstream many times as long as a typical one costs
// its client that much more.
func TestCosts(t *testing.T) {
	h := newHarness(t, "costs: {routes: [{path: /search, cost: 10}]}\n")
	if _, ev := h.get("/search?q=x", browserHeaders); ev.Request.Cost != 10 || ev.Request.Route != "/search" {
		t.Fatalf("fixed: %+v", ev.Request)
	}
	for i := range 60 {
		h.get(fmt.Sprintf("/page/%d", i), browserHeaders)
	}
	var ev events.Event
	for i := range 25 {
		_, ev = h.get(fmt.Sprintf("/heavy/report/%d", i), browserHeaders)
	}
	r := ev.Request
	if r.Route != "/heavy/report/:id" || r.CostSpent < 5 {
		t.Fatalf("heavy page: route %q, cost %d, spent %d", r.Route, r.Cost, r.CostSpent)
	}
	if r.Cost < 3 { // learned by now: expected up front
		t.Fatalf("expected cost of a learned route: %d", r.Cost)
	}
	_, ev = h.get("/page/x", browserHeaders)
	if c := ev.Request.Client.Cost1m; c < 100 || ev.Request.Swarm.Cost1m < c {
		t.Fatalf("client cost %d, swarm cost %d", c, ev.Request.Swarm.Cost1m)
	}
	top := h.srv.Costs.Top("", 5)
	if len(top) == 0 || top[0].Route != "/heavy/report/:id" {
		t.Fatalf("top: %+v", top)
	}
}
