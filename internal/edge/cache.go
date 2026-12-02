package edge

import (
	"context"
	"strings"

	"github.com/0x3e4/tempeh/internal/cache"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/stats"
)

// newCache is the memory each worker keeps answers in (cache.max_mb).
func newCache(cfg *config.Config) *cache.Store {
	return cache.NewStore(cacheSize(cfg))
}

func cacheSize(cfg *config.Config) (size, object int64) {
	mb, objectMB := cfg.Cache.MaxMB, cfg.Cache.MaxObjectMB
	if mb <= 0 || objectMB <= 0 { // a hand-made config
		mb, objectMB = 256, 8
	}
	return int64(mb) << 20, int64(objectMB) << 20
}

// askCache makes a request one the cache may answer, on a host it keeps
// (cache.hosts) and a path no rule bypasses. It runs once the rules let
// the request through: a request they refuse never reaches the cache, and
// one they let through gets what the upstream would answer it, kept.
//
// What tempeh reads of an answer, or must see go upstream, is never
// answered from the cache: a login, a path that starts a session, MCP.
func (s *Server) askCache(rc *reqCtx, u *upstream) {
	lim := s.limits.Load()
	if s.cache == nil || lim == nil || lim.cacheFor == nil || rc.login != nil || rc.sessionPath || rc.mcp != nil {
		return
	}
	host := stats.Host(rc.req.Host)
	pol, ok := lim.cacheFor(host, engine.NormalizePath(rc.req.Path))
	if !ok {
		return
	}
	// What the upstream is asked besides the address, kept apart: which
	// upstream, through which mount, and in which form. The name it is
	// sent, the visitor's Host and scheme, and the prefix a proxy in front
	// mounted it under go in X-Forwarded-* and Host, which the cache keys
	// itself (cache.keyedHeaders).
	var b strings.Builder
	b.WriteString(u.cacheID)
	b.WriteByte(0)
	if p := rc.route.route; p != nil {
		b.WriteString(p.strip)
	}
	if rc.markdown != nil {
		b.WriteString("\x00markdown")
	}
	rc.cache = &cache.Ask{Site: host, Scope: b.String(), Path: engine.NormalizePath(rc.req.Path), Policy: pol}
}

// cacheBackground is the context the cache asks the upstream again in, in
// the background (stale-while-revalidate): the request's route, for its
// timeouts, and nothing else of the request that has been answered.
func cacheBackground(ctx context.Context) context.Context {
	bg := context.Background()
	if rc, ok := ctx.Value(reqKey{}).(*reqCtx); ok {
		bg = context.WithValue(bg, reqKey{}, &reqCtx{route: rc.route})
	}
	return bg
}

// servedFromCache reports whether the answer came from the cache without
// the upstream asked for it: it says nothing of the upstream's speed or
// load, nor costs it anything.
func (rc *reqCtx) servedFromCache() bool {
	return rc != nil && rc.cache != nil && rc.cache.Outcome.Served()
}

// cacheOutcomes are what the cache does for a request, as
// tempeh_cache_total labels them.
var cacheOutcomes = [...]cache.Outcome{cache.Hit, cache.Miss, cache.Expired, cache.Revalidated,
	cache.Updating, cache.Stale, cache.Bypass, cache.Dynamic}

func (m *metrics) cacheOutcome(a *cache.Ask) {
	if a == nil || a.Outcome == "" {
		return
	}
	for i, o := range cacheOutcomes {
		if o == a.Outcome {
			m.cache[i].Add(1)
			break
		}
	}
	if a.Collapsed {
		m.cacheCollapsed.Add(1)
	}
}

// ApplyPurges drops from this worker's cache what the purges it has not
// applied yet name, here or from another worker. The sync calls it, and
// the admin API at once after a purge.
func (s *Server) ApplyPurges() int {
	if s.CachePurges == nil || s.cache == nil {
		return 0
	}
	s.purgeMu.Lock()
	defer s.purgeMu.Unlock()
	list := s.CachePurges.List() // under the lock: a list read before another call applied a purge would forget it
	if s.purged == nil {
		s.purged = map[string]bool{}
	}
	n := 0
	live := map[string]bool{}
	for _, p := range list {
		live[p.ID] = true
		if s.purged[p.ID] {
			continue
		}
		s.purged[p.ID] = true
		n += s.cache.Purge(func(k cache.Key) bool {
			return (p.Host == "*" || config.HostMatches([]string{p.Host}, k.Site)) && strings.HasPrefix(k.Path, p.Path)
		})
	}
	for id := range s.purged {
		if !live[id] {
			delete(s.purged, id) // gone from the table: never back
		}
	}
	return n
}

// CacheStats is what this worker's cache holds.
func (s *Server) CacheStats() cache.Stats {
	if s.cache == nil {
		return cache.Stats{}
	}
	return s.cache.Stats()
}
