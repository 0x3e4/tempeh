package edge

import (
	"net/http"
	"net/netip"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/mcp"
)

// matchMCP marks a request to a configured MCP endpoint (or the OAuth
// metadata on its host), before the body is read: messages are read whole.
func (s *Server) matchMCP(r *http.Request, rc *reqCtx) {
	ep, discovery := mcp.Match(s.limits.Load().mcp, r.Host, engine.NormalizePath(rc.req.Path))
	if ep == nil {
		return
	}
	rc.mcp = ep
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
	// Per session; before the client has one, per client address. The
	// session id stays in memory only.
	key := rc.mcp.Name + "\x00" + rc.req.ClientIP
	if id := rc.req.Headers["mcp-session-id"]; id != "" {
		key = rc.mcp.Name + "\x00s\x00" + id
	}
	info.Rate1m = s.mcpRates.Add(key)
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
	if d.Action == engine.ActionChallenge {
		d.Matches = append(d.Matches, engine.Match{Rule: "mcp.no_challenge", Title: "challenges do not apply to MCP endpoints",
			Source: "mcp", Mode: engine.ModeEnforce, Action: engine.ActionAllow, Phase: engine.PhaseRequest.String()})
		d.Action, d.Reason = engine.ActionAllow, "MCP endpoint, challenge skipped ("+d.Reason+")"
	}
	if d.ShadowAction == engine.ActionChallenge {
		d.ShadowAction = engine.ActionAllow
	}
	client, _ := netip.ParseAddr(rc.req.ClientIP)
	v := ep.Check(mcp.Request{Method: r.Method, Host: r.Host, Client: client, Origin: r.Header.Get("Origin"),
		Auth: r.Header.Get("Authorization"), ContentType: r.Header.Get("Content-Type"), Accept: r.Header.Get("Accept"),
		Version: r.Header.Get("MCP-Protocol-Version"), Complete: rc.raw != nil, Info: &rc.req.MCP})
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
		h.Set("WWW-Authenticate", `Bearer resource_metadata="`+rc.mcp.ResourceMetadataURL(req.Host)+`"`)
	case http.StatusTooManyRequests:
		h.Set("Retry-After", "60")
	case http.StatusMethodNotAllowed:
		h.Set("Allow", "GET, POST, DELETE")
	}
	w.WriteHeader(v.Status)
	_, _ = w.Write([]byte("MCP request refused: " + v.Detail + "\nReference: " + req.ID + "\n"))
}
