package edge

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/mcp"
	"github.com/0x3e4/tempeh/internal/onion"
)

// matchMCP marks a request to a configured MCP endpoint (or the OAuth
// metadata on its host), before the body is read: messages are read whole.
func (s *Server) matchMCP(r *http.Request, rc *reqCtx) {
	p := engine.NormalizePath(rc.req.Path)
	ep, discovery := mcp.Match(s.limits.Load().mcp, r.Host, p)
	if ep == nil {
		return
	}
	rc.mcp, rc.mcpExact = ep, mcp.Exact(ep, p, discovery)
	v := r.Header.Get("MCP-Protocol-Version")
	if len(v) > 40 {
		v = v[:40]
	}
	rc.req.MCP = engine.MCPInfo{Endpoint: ep.Name, Kind: mcp.Kind(r.Method, discovery),
		Session: r.Header.Get("Mcp-Session-Id") != "", ProtocolVersion: v}
}

// parseMCP reads the JSON-RPC message and counts it, so the rules see
// mcp.methods, mcp.tools and mcp.rate_1m.
func (s *Server) parseMCP(rc *reqCtx) {
	info := &rc.req.MCP
	if rc.mcp == nil || info.Kind != "message" {
		return
	}
	if rc.raw != nil {
		mcp.Parse(rc.raw, info)
	}
	// Per session, for sessions the server started; otherwise per client
	// address (/64 for IPv6), so a client can't escape the rate by making
	// up a new Mcp-Session-Id for every message. Session ids stay in
	// memory only: the rate is kept under a hash of the id, which is what
	// other workers see (cluster.redis). The address is kept under its
	// pseudonym with privacy.addresses: pseudonymize, the same on every
	// worker, since the table is shared; Name does not remember it, as
	// nothing resolves these keys back.
	key := rc.mcp.Name + "\x00a\x00" + s.Privacy.Name(clientKey(rc.req.ClientIP))
	if id := rc.req.Headers["mcp-session-id"]; id != "" && s.mcpSessions.has(rc.mcp.Name+"\x00"+id) {
		sum := sha256.Sum256([]byte(id))
		key = rc.mcp.Name + "\x00s\x00" + hex.EncodeToString(sum[:16])
	}
	info.Rate1m = s.mcpRates.Add(key)
}

func clientKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() {
		return ip
	}
	return onion.Prefix(a, 64).String() // a Tor circuit: its own
}

// sessions remembers the Mcp-Session-Id values MCP servers handed out, for
// a day, up to max of them.
type sessions struct {
	mu    sync.Mutex
	ids   map[string]time.Time
	max   int
	swept time.Time // when expired ids were last dropped
}

func newSessions(max int) *sessions { return &sessions{ids: map[string]time.Time{}, max: max} }

// add remembers id. A full table drops expired ids at most once a minute,
// and otherwise the one of a few that expires first, so a new session never
// costs a pass over all of them under the lock has() waits on.
func (s *sessions) add(id string) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, there := s.ids[id]; !there && len(s.ids) >= s.max {
		if now.Sub(s.swept) >= time.Minute {
			s.swept = now
			for k, until := range s.ids {
				if now.After(until) {
					delete(s.ids, k)
				}
			}
		}
		if len(s.ids) >= s.max {
			victim, first, n := "", time.Time{}, 0
			for k, until := range s.ids {
				if n == 0 || until.Before(first) {
					victim, first = k, until
				}
				if n++; n == 8 {
					break
				}
			}
			delete(s.ids, victim)
		}
	}
	s.ids[id] = now.Add(24 * time.Hour)
}

func (s *sessions) has(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.ids[id]
	return ok && time.Now().Before(until)
}

// noteMCPSession remembers a session an MCP server started.
func (s *Server) noteMCPSession(resp *http.Response) {
	rc, _ := resp.Request.Context().Value(reqKey{}).(*reqCtx)
	if rc == nil || rc.mcp == nil {
		return
	}
	if id := resp.Header.Get("Mcp-Session-Id"); id != "" && len(id) <= 256 {
		s.mcpSessions.add(rc.mcp.Name + "\x00" + id)
	}
}

// checkMCP applies the endpoint's own checks after the rules ran. On an
// MCP endpoint a challenge can't be answered (the clients are programs),
// so it is skipped; the checks here take its place.
func (s *Server) checkMCP(r *http.Request, rc *reqCtx) {
	ep := rc.mcp
	if ep == nil {
		return
	}
	d := &rc.decision
	if rc.mcpExact && (d.Action == engine.ActionChallenge || d.ShadowAction == engine.ActionChallenge || shadowMatched(d)) {
		// Noted for a rule in shadow too, as clear does.
		d.Matches = append(d.Matches, engine.Match{Rule: "mcp.no_challenge", Title: "challenges do not apply to MCP endpoints",
			Source: "mcp", Mode: engine.ModeEnforce, Action: engine.ActionAllow, Phase: engine.PhaseRequest.String()})
	}
	if d.Action == engine.ActionChallenge && rc.mcpExact {
		d.Action, d.Reason = engine.ActionAllow, "MCP endpoint, challenge skipped ("+d.Reason+")"
	}
	if d.ShadowAction == engine.ActionChallenge && rc.mcpExact {
		d.ShadowAction = engine.ActionAllow
	}
	v := ep.Check(mcpRequest(r, rc))
	if v == nil {
		return
	}
	m := engine.Match{Rule: "mcp." + v.Limit, Title: v.Detail, Source: "mcp", Mode: engine.ModeShadow,
		Action: engine.ActionBlock, Phase: engine.PhaseRequest.String()}
	if ep.Shadow() {
		d.Matches = append(d.Matches, m)
		d.ShadowAction = engine.ActionBlock
		return
	}
	m.Mode = engine.ModeEnforce
	d.Matches = append(d.Matches, m)
	d.ShadowAction = engine.ActionBlock
	if d.Action == engine.ActionBlock {
		return // a rule blocked it already, with its own reason
	}
	d.Action, d.Reason = engine.ActionBlock, "MCP "+ep.Name+": "+v.Detail
	rc.mcpRefused = v
}

func mcpRequest(r *http.Request, rc *reqCtx) mcp.Request {
	client, _ := netip.ParseAddr(rc.req.ClientIP)
	return mcp.Request{Method: r.Method, Host: r.Host, Path: engine.NormalizePath(rc.req.Path), Client: client, Origin: r.Header.Get("Origin"),
		Auth: r.Header.Get("Authorization"), ContentType: r.Header.Get("Content-Type"), Accept: r.Header.Get("Accept"),
		Version: r.Header.Get("MCP-Protocol-Version"), Complete: rc.raw != nil, Exact: rc.mcpExact, Info: &rc.req.MCP}
}

// refuseMCPEarly refuses a request that breaks its endpoint on the headers
// alone (no token, wrong client or origin, not JSON), before the body is
// read: whoever lacks a token can't make tempeh buffer max_body for every
// request they open. The rules don't run for it. In shadow mode it goes on
// and checkMCP records what would have been refused.
func (s *Server) refuseMCPEarly(r *http.Request, rc *reqCtx) bool {
	ep := rc.mcp
	if ep == nil || ep.Shadow() {
		return false
	}
	v := ep.CheckRequest(mcpRequest(r, rc))
	if v == nil {
		return false
	}
	rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
		Reason: "MCP " + ep.Name + ": " + v.Detail,
		Matches: []engine.Match{{Rule: "mcp." + v.Limit, Title: v.Detail, Source: "mcp", Mode: engine.ModeEnforce,
			Action: engine.ActionBlock, Phase: engine.PhaseRequest.String()}}}
	rc.mcpRefused = v
	return true
}

// mcpBufferBudget bounds the memory all MCP messages being read may take
// together. A message is read whole before the rules run, and the bearer
// token is only checked for being there (the server validates it), so
// without a budget anyone could make tempeh hold max_body per connection.
const mcpBufferBudget = 64 << 20

// mcpClientShare is what one client (an address, or an IPv6 /64) may hold of
// the budget, so that one client can't take all of it and lock everyone
// else out of MCP: with the default max_body, 16 messages being read.
const mcpClientShare = mcpBufferBudget / 16

// reserveMCP reserves what a message may take of the budget: its
// Content-Length when it says one, else max_body. Over the client's share it
// refuses the message with 429, over the budget with 503.
func (s *Server) reserveMCP(r *http.Request, rc *reqCtx) bool {
	if rc.mcp == nil || rc.req.MCP.Kind != "message" {
		return true
	}
	n := int64(rc.mcp.MaxBody)
	if cl := r.ContentLength; cl >= 0 && cl < n {
		n = cl + 1 // one more, to see that it is not larger
	}
	key := clientKey(rc.req.ClientIP)
	if s.mcpHeld.add(key, n) > mcpClientShare {
		s.mcpHeld.add(key, -n)
		return s.refuseBusy(rc, http.StatusTooManyRequests, "too many MCP messages from this client being read at once")
	}
	if s.mcpBuffered.Add(n) > mcpBufferBudget {
		s.mcpBuffered.Add(-n)
		s.mcpHeld.add(key, -n)
		return s.refuseBusy(rc, http.StatusServiceUnavailable, "too many MCP messages being read at once")
	}
	rc.mcpReserved, rc.mcpKey = n, key
	return true
}

// settleMCP gives back what a message reserved beyond its size once it is
// read: it holds only what it took until the request is done.
func (s *Server) settleMCP(rc *reqCtx) {
	if rc.mcpReserved == 0 || rc.raw == nil {
		return
	}
	if extra := rc.mcpReserved - int64(len(rc.raw)); extra > 0 {
		s.releaseMCP(rc, extra)
	}
}

// releaseMCP gives back n bytes of what rc holds of the budget.
func (s *Server) releaseMCP(rc *reqCtx, n int64) {
	if n <= 0 {
		return
	}
	s.mcpBuffered.Add(-n)
	s.mcpHeld.add(rc.mcpKey, -n)
	rc.mcpReserved -= n
}

func (s *Server) refuseBusy(rc *reqCtx, status int, detail string) bool {
	v := &mcp.Violation{Limit: "busy", Detail: detail, Status: status}
	rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
		Reason: "MCP " + rc.mcp.Name + ": " + v.Detail,
		Matches: []engine.Match{{Rule: "mcp.busy", Title: v.Detail, Source: "mcp", Mode: engine.ModeEnforce,
			Action: engine.ActionBlock, Phase: engine.PhaseRequest.String()}}}
	rc.mcpRefused = v
	return false
}

// held counts bytes per client.
type held struct {
	mu sync.Mutex
	m  map[string]int64
}

// add adds n to key and returns the new total; a total of 0 is dropped.
func (h *held) add(key string, n int64) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[string]int64{}
	}
	t := h.m[key] + n
	if t <= 0 {
		delete(h.m, key)
		return 0
	}
	h.m[key] = t
	return t
}

// refuseMCP answers a refused MCP request the way MCP clients understand:
// 401 with the resource metadata to start OAuth, 429 with Retry-After.
func (s *Server) refuseMCP(w http.ResponseWriter, req *engine.Request, rc *reqCtx) {
	v := rc.mcpRefused
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Tempeh-Request-Id", req.ID)
	switch v.Status {
	case http.StatusUnauthorized:
		h.Set("WWW-Authenticate", `Bearer resource_metadata="`+rc.mcp.ResourceMetadataURL(req.Host, engine.NormalizePath(req.Path))+`"`)
	case http.StatusTooManyRequests:
		h.Set("Retry-After", "60")
	case http.StatusMethodNotAllowed:
		h.Set("Allow", "GET, POST, DELETE")
	case http.StatusServiceUnavailable:
		h.Set("Retry-After", "5")
	}
	w.WriteHeader(v.Status)
	_, _ = w.Write([]byte("MCP request refused: " + v.Detail + "\nReference: " + req.ID + "\n"))
}
