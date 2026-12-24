package edge

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/cache"
	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/cost"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/mcp"
	"github.com/0x3e4/tempeh/internal/nel"
	"github.com/0x3e4/tempeh/internal/page"
	"github.com/0x3e4/tempeh/internal/pagescripts"
	"github.com/0x3e4/tempeh/internal/room"
	"github.com/0x3e4/tempeh/internal/stats"
)

// hotLimits are the limits a reload changes without a restart.
type hotLimits struct {
	body           *body.Limits
	sessionCookies map[string]bool
	hideHeaders    []string // hide_response_headers
	challenge      challengeOpts
	mcp            []mcp.Endpoint
	costs          *cost.Table
	pages          *page.Theme
	visitor        time.Duration // the visitor cookie's lifetime; 0: off
	visitorName    string        // visitor_cookie.name
	clearanceName  string        // challenge.cookie
	hosts          []string      // hosts from tempeh.yaml, normalized
	routes         map[string]config.RouteList
	backends       map[string]config.Backend
	botCategories  map[string]string // bots.categories: the bot rules in tempeh.yaml
	tlsVerify      string            // upstream_tls_verify, for routes added at runtime
	upstreamPQ     string            // upstream_post_quantum, for routes added at runtime
	upstreamAllow  config.Allow      // upstream_allow: what guarded routes may reach anyway
	originLock     []string          // origin_lock, normalized
	onionLocation  map[string]string // onion_location: host -> http://<name>.onion
	nelFor         func(host string) bool
	nelMaxAge      time.Duration
	scriptsFor     func(host string) bool                       // page_scripts
	markdownFor    func(host string) (bool, string)             // markdown: on, and the Content-Signal
	cacheFor       func(host, path string) (cache.Policy, bool) // cache: how a request is kept
	scriptsSample  int
	roomsOff       bool   // features.waiting_room false: no request waits in a room
	roomCookie     string // waiting_room.cookie
	roomAuto       func(host string) (room.Auto, bool)
	// waiting_room.rooms, .except: config.RoomKey
	roomKey   func(host, path string, encoded bool) (key string, always, except bool)
	canary    bool          // agent_canary.enabled
	canaryBan time.Duration // agent_canary.ban
	// networkFor is network for a host: gRPC (grpc.go).
	networkFor func(host string) config.Network
	// countryHeaders are every network.country_header (tellUpstream).
	countryHeaders []string
	// robotsFor is a host's entry of robots.hosts (robotstxt.go);
	// robotsHosts the entries, to see a reload change them.
	robotsFor   func(host string) (config.RobotsHost, bool)
	robotsHosts map[string]config.RobotsHost
}

// SetLimits applies the body and response limits, the challenge settings,
// the theme of the pages, the fixed costs and the hosts served of a
// (reloaded) configuration.
func (s *Server) SetLimits(cfg *config.Config) {
	cookies := make(map[string]bool, len(cfg.Limits.SessionCookies))
	for _, c := range cfg.Limits.SessionCookies {
		cookies[c] = true
	}
	// The dashboard may be behind this edge: its login proxy's secret passes
	// through on the way there, and is not to be kept.
	s.Events.RedactHeader(cfg.Dashboard.ProxyProof.Header)
	pages := &cfg.Pages
	if pages.Texts.Title == "" { // a hand-made config without a theme
		d := page.Defaults()
		_ = d.Prepare()
		pages = &d
	}
	costs, err := cost.NewTable(cfg.Costs.Default, cfg.Costs.Routes)
	if err != nil { // config.Load checked it; a hand-made config may not have
		costs, _ = cost.NewTable(1, nil)
	}
	if s.APIs != nil {
		s.APIs.Configure(cfg.OpenAPI.APIs)
	}
	// origin_lock goes by trusted_proxies, which only a restart takes up:
	// with other ranges than those running, a new lock would refuse what
	// comes through the proxy. It waits for the restart then.
	lock := cfg.LockedHosts()
	if !slices.Equal(cfg.TrustedProxies, s.cfg.TrustedProxies) {
		lock = nil
		if old := s.limits.Load(); old != nil {
			lock = old.originLock
		}
		if !slices.Equal(lock, cfg.LockedHosts()) {
			s.log.Warn("origin_lock waits for a restart: trusted_proxies changed, and only a restart takes it up")
		}
	}
	visitorName, clearanceName := cfg.VisitorCookie.Name, cfg.Challenge.Cookie
	if visitorName == "" || clearanceName == "" { // a hand-made config
		visitorName, clearanceName = visitorCookie, clearanceCookie
	}
	var cacheFor func(host, path string) (cache.Policy, bool) // features.cache off: no request is the cache's
	if cfg.Features.CacheOn() {
		cacheFor = cfg.CacheFor
	}
	var markdownFor func(host string) (bool, string) // features.markdown off: no page as Markdown
	if cfg.Features.MarkdownOn() {
		markdownFor = cfg.MarkdownFor
	}
	var scriptsFor func(host string) bool // features.page_scripts off: no policy on pages, no report taken
	if cfg.Features.PageScriptsOn() {
		scriptsFor = cfg.PageScriptsFor
	}
	prev := s.limits.Load()
	s.limits.Store(&hotLimits{body: &cfg.Limits.Body, sessionCookies: cookies,
		challenge: newChallengeOpts(cfg), mcp: cfg.MCP.Endpoints,
		costs: costs, pages: pages, visitor: visitorAge(cfg), visitorName: visitorName, clearanceName: clearanceName, hosts: cfg.HostList(),
		routes: cfg.Routes, backends: cfg.Backends, tlsVerify: cfg.UpstreamTLSVerify, upstreamPQ: cfg.UpstreamPostQuantum, upstreamAllow: cfg.UpstreamAllowed(), hideHeaders: cfg.HideResponseHeaders,
		botCategories: cfg.Bots.Categories, originLock: lock, onionLocation: cfg.OnionLocations(), nelFor: cfg.NELFor, nelMaxAge: cfg.NEL.MaxAge, scriptsFor: scriptsFor, markdownFor: markdownFor, cacheFor: cacheFor, scriptsSample: cfg.PageScripts.Sample, roomsOff: !cfg.Features.WaitingRoomOn(), roomCookie: cfg.WaitingRoom.Cookie, roomAuto: cfg.RoomAuto, roomKey: cfg.RoomKey, canary: cfg.AgentCanary.Enabled, canaryBan: cfg.AgentCanary.Ban, networkFor: cfg.NetworkFor, countryHeaders: cfg.CountryHeaders(),
		robotsFor: cfg.RobotsFor, robotsHosts: cfg.Robots.Hosts})
	if !maps.EqualFunc(prev.robotsHostsOf(), cfg.Robots.Hosts, func(a, b config.RobotsHost) bool { return a == b }) {
		// The change goes out at once, and the bots are held to the file
		// tempeh answers: not to the one before it, nor to a fetch begun
		// before it.
		s.robotsAnswers.reset()
		if s.robots != nil {
			s.robots.Reset()
		}
	}
	if s.cache != nil {
		s.cache.Resize(cacheSize(cfg))
		// Off: nothing kept, found or kept on the way, also of a request
		// that asked the cache before this reload. On again, nothing comes
		// back that a purge refused meanwhile would have dropped.
		s.cache.SetOff(cacheFor == nil)
	}
	s.configureSites()
	if s.Room != nil {
		s.Room.Configure(cfg.RoomFor)
	}
	if s.PageScripts != nil {
		s.PageScripts.Configure(cfg.PageScripts)
	}
	for host, loc := range cfg.OnionLocations() {
		if name := strings.TrimPrefix(strings.TrimPrefix(loc, "https://"), "http://"); !cfg.Serves(name) {
			s.log.Warn("onion_location names an onion service tempeh does not serve: add it to hosts if tempeh is behind it", "host", host, "onion", name)
		}
	}
}

// pageHeaders are what an HTML page of a host gets besides its own: the
// pointer to its onion service, and the policy for network error reports.
func (s *Server) pageHeaders(h http.Header, req *engine.Request) {
	s.onionLocation(h, req)
	s.nelPolicy(h, req)
}

// nelPolicy asks the browser to report what fails on the way to this
// host (nel): on an HTML answer over HTTPS, to tempeh's endpoint on the
// same origin. An upstream's own NEL policy stays, and is not added to.
func (s *Server) nelPolicy(h http.Header, req *engine.Request) {
	lim := s.limits.Load()
	if req == nil || req.Scheme != "https" || s.NEL == nil || lim.nelFor == nil || h.Get("NEL") != "" ||
		!strings.HasPrefix(strings.ToLower(h.Get("Content-Type")), "text/html") || !lim.nelFor(stats.Host(req.Host)) {
		return
	}
	n, reportTo := nel.Headers("https://"+req.Host, lim.nelMaxAge)
	h.Set("NEL", n)
	h.Add("Report-To", reportTo) // beside any group of the upstream's
}

// scriptsPolicy asks the browser to report every script a page runs and
// every address it sends a request to (page_scripts), on one HTML page of
// the upstream's in page_scripts.sample, and only report: nothing is
// blocked. Beside any policy of the upstream's, which stays as it is.
// tempeh's own pages, its error pages too, run tempeh's scripts, not the
// site's, and a page a shared cache may keep would carry the policy to
// every visitor: neither gets it.
func (s *Server) scriptsPolicy(resp *http.Response, req *engine.Request) {
	lim := s.limits.Load()
	if req == nil || s.PageScripts == nil || lim.scriptsFor == nil || resp.StatusCode >= 400 ||
		!wantsPage(resp.Request) || sharedCacheable(resp.Header) ||
		!strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") ||
		!lim.scriptsFor(stats.Host(req.Host)) {
		return
	}
	if lim.scriptsSample > 1 && rand.IntN(lim.scriptsSample) != 0 {
		return
	}
	resp.Header.Add("Content-Security-Policy-Report-Only", pagescripts.Policy())
}

// onionLocation sets Onion-Location on an HTML answer to a host with an
// onion service (onion_location), so Tor Browser offers to switch to the
// same page there. Only over HTTPS, which is the only place Tor Browser
// heeds it; never on an answer over the onion service itself; and never
// over one the upstream sent.
func (s *Server) onionLocation(h http.Header, req *engine.Request) {
	if req == nil || req.Scheme != "https" || req.Client.Onion || h.Get("Onion-Location") != "" ||
		!strings.HasPrefix(strings.ToLower(h.Get("Content-Type")), "text/html") {
		return
	}
	base := s.limits.Load().onionLocation[stats.Host(req.Host)]
	if base == "" {
		return
	}
	target := "/"
	if strings.HasPrefix(req.Path, "/") {
		target = req.Path
		if req.Query != "" {
			target += "?" + req.Query
		}
	}
	if strings.ContainsFunc(target, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return // cannot be from a parsed request line, nor go into a header
	}
	h.Set("Onion-Location", base+target)
}

// roundTheProxy reports whether req is for a host of origin_lock and came
// straight to tempeh, round the proxy in front of it: through no proxy of
// trusted_proxies (req.Proxy; for a reverse proxy's question, the hop
// before that proxy).
func (s *Server) roundTheProxy(req *engine.Request) bool {
	lock := s.limits.Load().originLock
	if len(lock) == 0 || req.Proxy != "" {
		return false
	}
	return slices.Contains(lock, "*") || config.HostMatches(lock, stats.Host(req.Host))
}

// readBody reads the first limits.buffer_body bytes of the body before the
// rules run, so they see its form fields and a slow sender never ties up an
// upstream connection, and inspects the rest as it streams upstream. It
// reports false after answering the client itself, when the body did not
// arrive in time.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request, rc *reqCtx) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	lim := s.limits.Load().body.For(r.Host)
	in := body.NewInspector(r.Header, r.ContentLength, lim)
	rc.body, rc.enforceBody = in, lim.Mode == body.Enforce && !rc.bypassed
	if s.Engine.Rules().ReadsBodyValues() {
		in.CheckValues() // of what is read below; what streams after the rules is no use to them
	}
	max := s.cfg.Limits.BufferBody
	hold := int64(0) // a gRPC call's: what of its body the rules judge again (grpcFirst)
	if rc.grpc {
		// A gRPC client that streams may send one message and wait for the
		// answer: a body read ahead would keep it waiting until its read
		// timeout. The rules judge the call again once its first message
		// came, before the upstream gets it.
		hold, max = max, 0
	}
	if rc.mcp != nil && rc.req.MCP.Kind == "message" {
		max, hold = int64(rc.mcp.MaxBody), 0 // a message is read whole, so every method in it is checked
	}
	if rc.apiReserved > 0 {
		max, hold = rc.apiReserved, 0 // read whole, to check it against its API's schema
	}
	var data []byte
	if max > 0 {
		var err error
		if data, err = io.ReadAll(io.LimitReader(r.Body, max+1)); err != nil {
			// Read deadline (ReadTimeout) or client went away.
			w.Header().Set("Connection", "close")
			http.Error(w, "request body not received in time", http.StatusRequestTimeout)
			return false
		}
		in.Write(data)
	}
	if max > 0 && int64(len(data)) <= max {
		rc.raw = data
		in.Close()
		r.Body = io.NopCloser(bytes.NewReader(data))
		r.ContentLength = int64(len(data))
		r.TransferEncoding = nil
	} else {
		// Larger than the buffer: send what we have, inspect the rest.
		var rd io.Reader = io.MultiReader(bytes.NewReader(data), &inspected{r.Body, in, rc.enforceBody, &rc.bodyFailed})
		if hold > 0 {
			rd = &grpcFirst{r: rd, max: hold, check: s.grpcCheck(rc), encoding: r.Header.Get("Grpc-Encoding"),
				refuse: func(detail string) error {
					v := in.Refuse("grpc_encoding", detail)
					if !rc.enforceBody {
						return nil // recorded, as any violation in shadow
					}
					rc.bodyFailed.Store(true)
					return v
				}}
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{rd, r.Body}
	}
	in.StopValues()
	rc.req.Body = in.Info()
	// body.text: the rules' alone, never kept, and decompressed as the
	// upstream reads it.
	text := body.Start(r.Header, data, engine.MaxBodyText)
	if !rc.grpc {
		// gRPC's, to a host without network.grpc (or no POST), Connect's
		// or gRPC-Web's, or a body that says its messages come
		// compressed: its messages as an RPC upstream reads them, or the
		// body refused where tempeh cannot read one.
		if rt, ok, bad := rpcBodyText(r.Header, data, text); ok {
			if bad != "" {
				in.Refuse("grpc_encoding", bad)
			}
			text = rt
		}
	}
	rc.req.SetBodyText(text, rc.req.Body.Type)
	return true
}

// inspected feeds the streamed part of a body to its inspector. In enforce
// mode a violation ends the body with an error, so the upstream never
// receives the rest: the reverse proxy aborts the upstream request.
// failed records that the body ended on the client's side (a violation,
// the client gone, its read deadline): the upstream request fails then
// for no fault of the address.
type inspected struct {
	r       io.Reader
	in      *body.Inspector
	enforce bool
	failed  *atomic.Bool
}

func (b *inspected) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	verr := b.in.Write(p[:n])
	if errors.Is(err, io.EOF) {
		if e := b.in.Close(); e != nil {
			verr = e
		}
	}
	if verr != nil && b.enforce {
		b.failed.Store(true)
		return 0, verr
	}
	if err != nil && !errors.Is(err, io.EOF) {
		b.failed.Store(true)
	}
	return n, err
}

// noteBody adds a body limit violation to the decision, once: right after
// the rules ran (found in the buffered part, status 0) or after forwarding
// (found in the streamed rest; status is what the client got). It reports
// whether it turned the decision into a block.
func (s *Server) noteBody(rc *reqCtx, status int) bool {
	streamed := status != 0
	if s.noteLate(rc, status) {
		return true
	}
	if rc.body == nil || rc.bodyNoted {
		return false
	}
	v := rc.body.Err()
	if v == nil {
		return false
	}
	rc.bodyNoted = true
	d := &rc.decision
	m := engine.Match{Rule: "limits.body." + v.Limit, Title: v.Detail, Source: "limit",
		Mode: engine.ModeShadow, Action: engine.ActionBlock, Phase: engine.PhaseRequest.String()}
	if !rc.enforceBody {
		if streamed && d.ShadowAction != engine.ActionBlock && d.Action != engine.ActionBlock {
			s.Counters.ShadowBlocks.Add(1)
		}
		d.Matches = append(d.Matches, m)
		d.ShadowAction = engine.ActionBlock
		return false
	}
	m.Mode = engine.ModeEnforce
	d.Matches = append(d.Matches, m)
	d.Action, d.ShadowAction, d.Reason = engine.ActionBlock, engine.ActionBlock, v.Error()
	if streamed && !rc.bodyDenied {
		// The upstream answered before reading the whole body, and that
		// answer reached the client; the rest of the body never got there.
		d.Reason += fmt.Sprintf("; cut off after the upstream had answered %d", status)
	}
	return true
}

var errWithheld = errors.New("response withheld")

// checkResponse withholds responses that set a session cookie to something
// other than a session id: with PHP2Shell, PHP returns process memory in
// PHPSESSID, which is what makes the code execution reliable.
//
// It also drops Alt-Svc: the upstream does not know the public endpoint, and
// an alternative service it announces (HTTP/3 on UDP, say) would take
// clients past tempeh.
//
// And it replaces the errors pages.errors lists with the error page.
func (s *Server) checkResponse(resp *http.Response) error {
	rc, _ := resp.Request.Context().Value(reqKey{}).(*reqCtx)
	served := rc.servedFromCache() // the upstream was not asked for it
	switch {
	case rc == nil || served:
	case rc.cache != nil && !rc.cache.Answered.IsZero():
		// What the upstream took, not the wait for another request of the
		// address, nor the cache reading the whole answer to keep it.
		rc.measureAnswer(rc.cache.Sent, rc.cache.Answered)
	case !rc.upstreamStart.IsZero():
		rc.measureAnswer(rc.upstreamStart, time.Now())
	}
	if rc != nil && !served {
		rc.upStatus = resp.StatusCode // before an error page or a withheld answer takes its place
	}
	if rc != nil && rc.cache != nil && rc.cache.Outcome == cache.Stale {
		rc.upstreamBad = true // it failed: a kept answer stood in
	}
	resp.Header.Del("Alt-Svc")
	if rc != nil && !served && !rc.visitor.open() && (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout) {
		// The upstream says it is not coping (waiting_room.auto); not when
		// it answered so while the visitor's body was still awaited, as a
		// proxy behind gives a slow upload a 502 or 504 when tired of it.
		rc.upstreamBad = true
	}
	if rc != nil {
		// The answer began: in the host's load the request counts no
		// longer. Its copy to the client goes at the client's pace (one
		// that stops reading, a gRPC stream that lasts for hours, a
		// WebSocket after its 101).
		rc.endFlight()
	}
	s.noteMCPSession(resp)
	if rc != nil {
		noteLoginAnswer(resp, rc)
		s.noteSessionAnswer(resp, rc)
	}
	lim := s.limits.Load()
	for _, h := range lim.hideHeaders { // what would name the software behind tempeh
		resp.Header.Del(h)
	}
	if cookies := lim.sessionCookies; len(cookies) > 0 {
		for _, sc := range resp.Header["Set-Cookie"] {
			nv, _, _ := strings.Cut(sc, ";")
			name, value, _ := strings.Cut(nv, "=")
			name = strings.TrimSpace(name)
			if cookies[name] && !sessionID(strings.TrimSpace(value)) {
				rc.withheld = name
				return errWithheld
			}
		}
	}
	// A browser that asks for a WebSocket has no use for any answer but the
	// 101, and shows none. The browser checks excuse such a request, so what
	// else would go out went to a script that poses as one.
	if rc != nil && resp.StatusCode/100 == 2 && rc.req.Client.ClaimsBrowser && classify.WebSocket(rc.req) {
		rc.notSwitched = true
		return errWithheld
	}
	// A request an agent asked Markdown for is no page a browser shows,
	// though tempeh asked the upstream for HTML: no visitor cookie, and an
	// error goes as the upstream wrote it.
	page := wantsPage(resp.Request) && (rc == nil || rc.markdown == nil)
	if rc != nil && lim.visitor > 0 && !rc.req.Client.Returning && page && !sharedCacheable(resp.Header) {
		setVisitor(resp.Header, lim.visitorName, s.visitorToken(rc.req, time.Now(), rc.visits), rc.req.Scheme == "https", lim.visitor)
	}
	if rc != nil && resp.StatusCode >= 400 && page {
		if th := lim.pages.For(rc.req.Host); th.Replaces(resp.StatusCode) {
			replaceError(resp, s.theme(lim, rc.req.Host).In(resp.Request.Header.Get("Accept-Language")), rc.req.ID)
		}
	}
	if rc != nil {
		s.pageHeaders(resp.Header, rc.req) // after replaceError: its page is HTML too
		s.scriptsPolicy(resp, rc.req)
	}
	if rc != nil && s.Sites != nil && resp.StatusCode == http.StatusOK && wantsPage(resp.Request) &&
		strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		// A page of a host tempeh.yaml doesn't name: its look is learned.
		s.Sites.Seen(lim.pages.For(rc.req.Host), rc.req.Host, s.addedHost)
	}
	return nil
}

// bodyHeaders describe the upstream's body, and go with it when the error
// page replaces it. The status and the rest stay: Retry-After, Set-Cookie,
// Strict-Transport-Security.
var bodyHeaders = []string{"Content-Type", "Content-Length", "Content-Encoding", "Content-Language",
	"Content-Disposition", "Content-Location", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified",
	"Expires", "Cache-Control", "Content-Security-Policy", "Content-Security-Policy-Report-Only",
	"Content-Digest", "Repr-Digest", "Digest", "Link", "Refresh"}

// replaceError puts the error page in th in place of the upstream's body.
func replaceError(resp *http.Response, th *page.Theme, id string) {
	var buf bytes.Buffer
	nonce := page.Nonce()
	if th.Render(&buf, page.Page{Nonce: nonce, Reference: id, Error: resp.StatusCode}) != nil {
		return
	}
	// Read what is left of a small page, so the connection is reused.
	_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
	resp.Body.Close()
	h := resp.Header
	for _, k := range bodyHeaders {
		h.Del(k)
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", page.CSP(nonce, false, false))
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Tempeh-Request-Id", id)
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	resp.ContentLength = int64(buf.Len())
	resp.TransferEncoding = nil
	resp.Body = io.NopCloser(&buf)
}

// sessionID reports whether v could be a PHP session id: at most 256
// letters, digits, ',' and '-' (PHP refuses anything else itself).
func sessionID(v string) bool {
	if len(v) > 256 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == ',' || c == '-') {
			return false
		}
	}
	return true
}

// robotsHostsOf is robots.hosts as l had it; none before the first.
func (l *hotLimits) robotsHostsOf() map[string]config.RobotsHost {
	if l == nil {
		return nil
	}
	return l.robotsHosts
}
