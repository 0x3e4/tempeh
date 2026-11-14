package edge

import (
	"context"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
)

// ShareVia shares the counters this server keeps with the other workers
// of c: per client, per swarm, per verified operator and MCP session, and
// the kernel blocklist. Call it before Run.
func (s *Server) ShareVia(c *cluster.Cluster) {
	s.cluster = c
	s.Tracker.Share()
	if s.Privacy != nil { // the counts shared through Redis name no address
		s.Tracker.Name, s.Tracker.Resolve = s.clientName, s.clientOf
	}
	c.Share("clients", s.Tracker, false)
	s.Tracker.Fetch = func(key string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Fetch(ctx, "clients", key)
	}
	if s.Swarms != nil {
		s.Swarms.Share()
		c.Share("swarms", s.Swarms, true)
	}
	if s.Nets != nil {
		s.Nets.Share()
		c.Share("networks", s.Nets, true)
	}
	s.operators.Share()
	c.Share("operators", s.operators, false)
	s.mcpRates.Share()
	c.Share("mcp", s.mcpRates, false)
	if s.Blocklist != nil {
		s.Blocklist.Share(c.Set("blocklist"))
	}
}
