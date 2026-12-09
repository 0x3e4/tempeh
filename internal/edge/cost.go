package edge

import (
	"net/http"

	"github.com/0x3e4/tempeh/internal/cost"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/stats"
)

// priceRequest sets req.Route and req.Cost, what the request is expected
// to cost the upstream: its route's fixed cost, else what tempeh learned
// about the route, else costs.default. Every request counts it towards its
// client and swarm when it arrives, whether it is forwarded or not.
func (s *Server) priceRequest(req *engine.Request, rc *reqCtx) {
	p := engine.NormalizePath(req.Path)
	host := stats.Host(req.Host)
	req.Route = cost.Template(p)
	t := s.limits.Load().costs
	if c, ok := t.Fixed(host, p); ok {
		req.Cost, rc.fixedCost = c, true
		return
	}
	if s.Costs != nil {
		if c, ok := s.Costs.Expected(host, req.Route); ok {
			req.Cost = c
			return
		}
	}
	req.Cost = t.Default()
}

// spend learns from how long the upstream took to answer a forwarded
// request, sets req.CostSpent, and returns how much more it cost than
// expected, which is added to its client and swarm. A request that cost
// less is not refunded: it was asked for at the expected price.
func (s *Server) spend(req *engine.Request, rc *reqCtx) int {
	req.CostSpent = req.Cost
	var measured int
	switch ttfb := rc.loadTTFB(); {
	case s.Costs == nil || req.Status >= 500:
		return 0 // the upstream failing: no measure of the work
	case ttfb > 0:
		measured = s.Costs.Observe(stats.Host(req.Host), req.Route, ttfb)
	case rc.paced && !rc.servedFromCache():
		// The visitor had a part in the time (a slow upload): it pays for
		// all of it, and the route learns nothing of it.
		measured = s.Costs.Cost(stats.Host(req.Host), rc.wall)
	default:
		return 0 // nothing measured
	}
	if rc.fixedCost || measured == 0 {
		return 0
	}
	req.CostSpent = measured
	extra := measured - req.Cost
	if extra > 0 && s.Swarms != nil && req.Swarm.ID != "" {
		s.Swarms.AddCost(stats.Host(req.Host), req.Swarm.ID, extra)
	}
	return max(extra, 0)
}

// noteSize learns what the upstream answered. HEAD and 304 say nothing
// about what the route's answer weighs.
func (s *Server) noteSize(req *engine.Request, n int64) {
	if s.Costs != nil && req.Method != http.MethodHead && req.Status != http.StatusNotModified && req.Status < 500 {
		s.Costs.ObserveSize(stats.Host(req.Host), req.Route, req.Status, n)
	}
}

// expectedSize estimates what the upstream would have sent for a request
// tempeh refused.
func (s *Server) expectedSize(req *engine.Request) int64 {
	if s.Costs == nil {
		return 0
	}
	return s.Costs.Size(stats.Host(req.Host), req.Route)
}

// keptFromUpstream says whether tempeh answered in the upstream's place:
// blocked or held and refused, and never forwarded. A challenge doesn't
// count: the visitor who solves it comes back and is forwarded after all.
func (s *Server) keptFromUpstream(r *http.Request, rc *reqCtx, auth bool) bool {
	d := &rc.decision
	return rc.upstreamStart.IsZero() && r.URL.Path != ChallengePath && !rc.loginFull &&
		(d.Action == engine.ActionBlock || d.Action == engine.ActionLabyrinth || d.Action == engine.ActionTarpit && !auth)
}
