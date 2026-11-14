package edge

import (
	"net/netip"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/onion"
	"github.com/0x3e4/tempeh/internal/stats"
	"github.com/0x3e4/tempeh/internal/swarm"
)

// observeSwarm counts the request towards the swarm of clients that look
// like it on its host, and sets req.Swarm for the rules. Each worker counts
// what it sees: behind a load balancer, a worker sees its share of a swarm.
func (s *Server) observeSwarm(req *engine.Request, client netip.Addr, cleared bool) {
	if s.Swarms == nil {
		return
	}
	id := swarm.ID(req)
	st := s.Swarms.Observe(stats.Host(req.Host), id, swarm.Sample{
		Client:    client,
		URI:       req.URI(),
		Cookie:    req.Header("cookie") != "",
		Referer:   req.Header("referer") != "",
		Cleared:   cleared,
		Returning: req.Client.Returning,
		Cost:      req.Cost,
		Family:    req.Client.UAFamily, JA4: req.TLS.JA4, UA: req.Header("user-agent"),
	})
	req.Swarm = engine.SwarmInfo{ID: id, Rate1m: st.Rate1m, IPs1m: st.IPs1m, URIs1m: st.URIs1m,
		PerIP: st.PerIP(), Spread: st.Spread(), Cookieless: st.Cookieless, Refererless: st.Refererless, Cleared: st.Cleared,
		Returning: st.Returning, Cost1m: st.Cost1m, Blocked: st.Blocked, Penalty: st.Penalty}
	if s.limits.Load().visitor == 0 {
		req.Swarm.Returning = 1 // unknown: no swarm looks like it never comes back
	}
}

// netOf is the IPv6 network a client is in (swarms.network_prefix), or ""
// for IPv4: an IPv4 address is already the unit a client is tracked by. A
// Tor circuit is in none: its prefix holds every onion visitor, no network
// anyone was given.
func (s *Server) netOf(client netip.Addr) string {
	bits := s.cfg.Swarms.NetworkPrefix
	if s.Nets == nil || bits <= 0 || !client.Is6() || client.Is4In6() || onion.Circuit(client) {
		return ""
	}
	p, err := client.Prefix(bits)
	if err != nil {
		return ""
	}
	return s.shown(p.String()) // its pseudonym with privacy.addresses: pseudonymize
}

// observeNet counts the request towards the client's IPv6 network, on all
// hosts, and towards the clients in it that look like this one (the same
// swarm id), and sets client.net_*. A client counts once per /64.
func (s *Server) observeNet(req *engine.Request, client netip.Addr, cleared bool) {
	net := s.netOf(client)
	if net == "" {
		return
	}
	sample := swarm.Sample{
		Client:    client,
		URI:       req.URI(),
		Cookie:    req.Header("cookie") != "",
		Referer:   req.Header("referer") != "",
		Cleared:   cleared,
		Returning: req.Client.Returning,
		Cost:      req.Cost,
		Family:    req.Client.UAFamily, JA4: req.TLS.JA4, UA: req.Header("user-agent"),
	}
	all := s.Nets.Observe("", net, sample)
	id := req.Swarm.ID
	if id == "" {
		id = swarm.ID(req)
	}
	alike := s.Nets.Observe("", net+" "+id, sample)
	c := &req.Client
	c.Net, c.NetRate1m, c.NetClients1m, c.NetPenalty = net, all.Rate1m, all.IPs1m, all.Penalty
	c.NetAlikeRate1m, c.NetAlikeClients1m = alike.Rate1m, alike.IPs1m
}

// judgeNet records what became of a request in its network, as Judge does
// for its swarm.
func (s *Server) judgeNet(req *engine.Request, refused bool, penalty float64) {
	net := req.Client.Net
	if s.Nets == nil || net == "" {
		return
	}
	s.Nets.Judge("", net, refused, penalty)
	s.Nets.Judge("", net+" "+req.Swarm.ID, refused, penalty)
}
