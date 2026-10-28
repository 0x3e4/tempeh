package edge

import (
	"net/http"
	"net/netip"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/stats"
	"github.com/0x3e4/tempeh/internal/swarm"
)

// observeSwarm counts the request towards the swarm of clients that look
// like it on its host, and sets req.Swarm for the rules. Each worker counts
// what it sees: behind a load balancer, a worker sees its share of a swarm.
func (s *Server) observeSwarm(r *http.Request, req *engine.Request, client netip.Addr) {
	if s.Swarms == nil {
		return
	}
	id := swarm.ID(req)
	st := s.Swarms.Observe(stats.Host(req.Host), id, swarm.Sample{
		Client:  client,
		URI:     req.URI(),
		Cookie:  req.Header("cookie") != "",
		Referer: req.Header("referer") != "",
		Cleared: s.cleared(r, req),
		Cost:    req.Cost,
		Family:  req.Client.UAFamily, JA4: req.TLS.JA4, UA: req.Header("user-agent"),
	})
	req.Swarm = engine.SwarmInfo{ID: id, Rate1m: st.Rate1m, IPs1m: st.IPs1m, URIs1m: st.URIs1m,
		PerIP: st.PerIP(), Spread: st.Spread(), Cookieless: st.Cookieless, Refererless: st.Refererless, Cleared: st.Cleared, Cost1m: st.Cost1m}
}
