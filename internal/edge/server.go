package edge

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/fingerprint"
	"github.com/0x3e4/tempeh/internal/geo"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
	"github.com/0x3e4/tempeh/internal/verify"
)

// Counters are exported through the admin API and /metrics.
type Counters struct {
	Requests     atomic.Uint64
	Allowed      atomic.Uint64
	Blocked      atomic.Uint64
	Tarpitted    atomic.Uint64
	BannedHits   atomic.Uint64
	ShadowBlocks atomic.Uint64 // requests shadow rules would have blocked
	EngineErrors atomic.Uint64
	UpstreamErrs atomic.Uint64
	Limited      atomic.Uint64 // requests rejected by the per-client concurrency cap
	// UntrustedForwarded counts requests carrying forwarding headers from
	// peers outside trusted_proxies (a misconfiguration hint).
	UntrustedForwarded atomic.Uint64
}

// Server is the inline proxy.
type Server struct {
	cfg     *config.Config
	Engine  *engine.Engine
	Tracker *state.Tracker
	Bans    *state.Bans
	Events  *events.Log
	Stats   *stats.Aggregator // optional
	// Blocklist receives clients escalated to the kernel (optional).
	Blocklist *state.Blocklist
	// Notifier sends alerts (optional; nil disables).
	Notifier *notify.Notifier
	// Geo looks up client.country when no trusted header set it (optional).
	Geo      *geo.DB
	Counters Counters
	metrics  metrics

	proxy    *httputil.ReverseProxy
	tarpit   chan struct{}
	inflight *inflight
	verifier classify.Verifier

	warnedPeers sync.Map // peers already reported by noteUntrustedForwarding
	warned      atomic.Int64
	log         *slog.Logger
}

// New builds a server. The engine, tracker, bans and event log are shared
// with the admin API.
func New(cfg *config.Config, eng *engine.Engine, tr *state.Tracker, bans *state.Bans, ev *events.Log, log *slog.Logger) (*Server, error) {
	target, err := url.Parse(cfg.Upstream)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return nil, fmt.Errorf("invalid upstream %q", cfg.Upstream)
	}
	s := &Server{cfg: cfg, Engine: eng, Tracker: tr, Bans: bans, Events: ev, log: log,
		tarpit: make(chan struct{}, max(cfg.Tarpit.MaxConcurrent, 1)), inflight: newInflight(cfg.Limits.MaxInflightPerClient)}
	if cfg.VerifyCrawlers {
		s.verifier = verify.New(50_000)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = 512
	transport.MaxIdleConnsPerHost = 256
	transport.ResponseHeaderTimeout = 60 * time.Second

	s.proxy = &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host // upstream virtual hosts keep working
			rc := pr.In.Context().Value(reqKey{}).(*reqCtx)
			// Keep the chain from trusted proxies (all header lines: some
			// proxies add a line instead of appending), then add the peer.
			if xff := pr.In.Header.Values("X-Forwarded-For"); len(xff) > 0 && rc.trustedPeer {
				pr.Out.Header.Set("X-Forwarded-For", strings.Join(xff, ", "))
			}
			pr.SetXForwarded()
			h := pr.Out.Header
			h.Set("X-Real-IP", rc.req.ClientIP)
			h.Set("X-Tempeh-Request-Id", rc.req.ID)
			h.Set("X-Tempeh-Score", strconv.Itoa(rc.decision.Score))
			h.Set("X-Tempeh-Category", rc.req.Client.Category)
			if rc.req.TLS.JA4 != "" {
				h.Set("X-Tempeh-JA4", rc.req.TLS.JA4)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.Counters.UpstreamErrs.Add(1)
			if !errors.Is(err, context.Canceled) {
				s.log.Warn("upstream error", "err", err)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return s, nil
}

// maxMethodLen bounds the request method (the longest registered HTTP
// method, UPDATEREDIRECTREF, has 17 characters).
const maxMethodLen = 32

type reqKey struct{}

// reqCtx travels with the request through the reverse proxy.
type reqCtx struct {
	req         *engine.Request
	decision    engine.Decision
	trustedPeer bool
}

// ServeHTTP is called by net/http for every request, each on its own
// goroutine.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	s.Counters.Requests.Add(1)
	if len(r.Method) > maxMethodLen {
		// Real methods are short words; a huge token only costs memory.
		w.Header().Set("Connection", "close")
		http.Error(w, "invalid method", http.StatusBadRequest)
		return
	}

	peer := peerAddr(r.RemoteAddr)
	rc := &reqCtx{trustedPeer: s.cfg.Trusted(peer)}
	req := s.buildRequest(r, peer, rc.trustedPeer)
	rc.req = req
	client, _ := netip.ParseAddr(req.ClientIP)
	limited := !s.inflight.acquire(client)
	if !limited {
		defer s.inflight.release(client)
	}

	st := s.Tracker.ObserveRequest(client, req.Path)
	req.Client.Rate1m, req.Client.Errors1m, req.Client.NotFound1m = st.Rate1m, st.Errors1m, st.NotFound1m
	req.Client.DistinctPaths1m, req.Client.Penalty = st.DistinctPaths1m, st.Penalty
	classify.Apply(req, s.verifier)

	rs := s.Engine.Rules()
	ev := events.Event{}
	if limited {
		s.Counters.Limited.Add(1)
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: fmt.Sprintf("more than %d concurrent requests from this client", s.cfg.Limits.MaxInflightPerClient)}
	} else if ban := s.Bans.Match(client, req.TLS.JA4); ban != nil {
		s.Counters.BannedHits.Add(1)
		ev.Ban = ban.ID
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: "ban " + ban.ID + " (" + ban.Kind + " " + ban.Value + ")"}
	} else {
		t0 := time.Now()
		rc.decision = s.evaluate(rs, req)
		s.metrics.evalTime.observe(time.Since(t0))
	}
	d := &rc.decision
	if d.ShadowAction == engine.ActionBlock && d.Action != engine.ActionBlock {
		s.Counters.ShadowBlocks.Add(1)
	}

	rec := &statusRecorder{ResponseWriter: w}
	proxied := false
	switch d.Action {
	case engine.ActionBlock:
		s.Counters.Blocked.Add(1)
		if limited {
			rec.Header().Set("Retry-After", "1")
			http.Error(rec, "too many concurrent requests", http.StatusTooManyRequests)
		} else {
			s.deny(rec, req)
		}
	case engine.ActionTarpit:
		s.Counters.Tarpitted.Add(1)
		proxied = s.doTarpit(rec, r, req)
		if proxied {
			s.forward(rec, r, rc)
		}
	default:
		s.Counters.Allowed.Add(1)
		proxied = true
		s.forward(rec, r, rc)
	}

	// Response phase: rules that needed the status, and reputation. Only
	// upstream statuses count towards the client's error counters.
	req.Status = rec.code()
	var penalty float64
	upstreamStatus := 0
	if proxied {
		upstreamStatus = req.Status
		ev.ResponseMatches, penalty = rs.EvaluateResponse(req, d)
	} else if d.Action == engine.ActionBlock && ev.Ban == "" && !limited {
		// No penalty for the concurrency cap: it is usually a busy NAT, not abuse.
		penalty = s.cfg.State.BlockPenalty
	}
	reputation := s.Tracker.ObserveResponse(client, upstreamStatus, penalty)
	s.escalate(client, rc.trustedPeer, reputation, req, d)

	ev.Request = req.Snapshot()
	ev.Decision = *d
	ev.DurationMS = float64(time.Since(start).Microseconds()) / 1000
	s.Events.Record(ev)

	s.metrics.decision(string(d.Action), req.Client.Category)
	s.metrics.status(req.Status)
	if s.Stats != nil {
		s.Stats.Add(Observation(&ev))
	}
}

// Observation is what an event contributes to the stats, for live requests
// and for events restored from the log after a restart.
func Observation(ev *events.Event) stats.Observation {
	r, d := &ev.Request, &ev.Decision
	rules := make([]string, 0, len(d.Matches)+len(ev.ResponseMatches))
	for _, m := range d.Matches {
		if m.Source != "state" {
			rules = append(rules, m.Rule)
		}
	}
	for _, m := range ev.ResponseMatches {
		rules = append(rules, m.Rule)
	}
	return stats.Observation{
		Time: r.Time, Action: string(d.Action), ShadowAction: string(d.ShadowAction), Banned: ev.Ban != "",
		Category: r.Client.Category, Client: r.ClientIP, Path: engine.NormalizePath(r.Path),
		JA4: r.TLS.JA4, Country: r.Client.Country, Host: stats.Host(r.Host), Rules: rules, Status: r.Status,
	}
}

// escalate adds persistent offenders to the kernel blocklist. Only direct
// TCP peers qualify: their address is proven by the handshake, whereas an
// address from X-Forwarded-For cannot be dropped in the kernel at all.
func (s *Server) escalate(client netip.Addr, viaProxy bool, reputation float64, req *engine.Request, d *engine.Decision) {
	th := s.cfg.Kernel.EscalatePenalty
	if s.Blocklist == nil || th <= 0 || reputation < th || viaProxy || !client.IsValid() || client.IsLoopback() ||
		!s.cfg.MayEscalate(client) {
		return
	}
	p := state.KernelPrefix(client)
	ttl := s.cfg.Kernel.EscalateTTL
	if !s.Blocklist.Add(p, ttl, fmt.Sprintf("reputation %.0f >= %.0f", reputation, th)) {
		return
	}
	s.log.Info("client escalated to the kernel blocklist", logship.StreamKey, logship.StreamAudit,
		"prefix", p.String(), "reputation", reputation, "ttl", ttl, "request_id", req.ID)
	if s.Notifier.Enabled(notify.Escalation) {
		// Only facts tempeh derived itself, plus a sanitized path: the
		// User-Agent and query string are attacker-chosen free text (and
		// the query may carry secrets), so they stay in the event log.
		client := req.Client.Category + ", " + req.Client.UAFamily
		if req.Client.Bot != "" {
			client += " (" + req.Client.Bot + ")"
		}
		lines := []string{
			fmt.Sprintf("reputation %.0f (threshold %.0f), blocked for %s", reputation, th, ttl),
			"last request: " + notify.Path(req.Method, 10) + " " + notify.Path(engine.NormalizePath(req.Path), 100),
			"client: " + notify.Untrusted(client, 80),
			"details: tempeh ctl why " + req.ID,
		}
		if d.Reason != "" {
			lines = append(lines, "decision: "+string(d.Action)+" ("+notify.Untrusted(d.Reason, 80)+")")
		}
		if ja4Format.MatchString(req.TLS.JA4) { // from a trusted proxy header it could be anything
			lines = append(lines, "ja4: "+req.TLS.JA4)
		}
		s.Notifier.Notify(notify.Event{Kind: notify.Escalation, Severity: notify.Warning,
			Title: "kernel block " + p.String(), Lines: lines})
	}
}

var ja4Format = regexp.MustCompile(`^[tqd][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// evaluate runs the engine, converting a panic into the configured
// fail-open or fail-closed decision.
func (s *Server) evaluate(rs *engine.RuleSet, req *engine.Request) (d engine.Decision) {
	defer func() {
		if p := recover(); p != nil {
			s.Counters.EngineErrors.Add(1)
			s.log.Error("engine panic", "panic", p, "request", req.ID)
			d = engine.Decision{Action: engine.ActionAllow, ShadowAction: engine.ActionAllow, Reason: "engine error (fail open)"}
			if !s.cfg.FailOpen {
				d.Action, d.ShadowAction, d.Reason = engine.ActionBlock, engine.ActionBlock, "engine error (fail closed)"
			}
		}
	}()
	d = rs.Evaluate(req)
	if len(d.Errors) > 0 {
		s.Counters.EngineErrors.Add(1)
	}
	return d
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	for k := range r.Header {
		if strings.HasPrefix(k, "X-Tempeh-") { // never trust these from clients
			r.Header.Del(k)
		}
	}
	if !bufferBody(w, r, s.cfg.Limits.BufferBody) {
		return
	}
	s.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), reqKey{}, rc)))
}

func (s *Server) deny(w http.ResponseWriter, req *engine.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Tempeh-Request-Id", req.ID)
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, "Request blocked.\nReference: %s\n", req.ID)
}

// doTarpit holds the request for the configured delay. It reports whether
// the request should then be forwarded. Tarpitting costs the attacker time
// (one fewer request in flight) while a false positive only sees a slow
// response. The number of held requests is capped so tarpitting cannot
// exhaust our own resources; beyond the cap requests are rejected.
func (s *Server) doTarpit(w *statusRecorder, r *http.Request, req *engine.Request) bool {
	select {
	case s.tarpit <- struct{}{}:
		defer func() { <-s.tarpit }()
	default:
		s.deny(w, req)
		return false
	}
	t := time.NewTimer(s.cfg.Tarpit.Delay)
	defer t.Stop()
	select {
	case <-t.C:
	case <-r.Context().Done():
		w.status = 499 // client gave up (nginx's convention)
		return false
	}
	if s.cfg.Tarpit.Then == "block" {
		s.deny(w, req)
		return false
	}
	return true
}

// buildRequest converts an *http.Request into the engine's request model.
func (s *Server) buildRequest(r *http.Request, peer netip.Addr, trustedPeer bool) *engine.Request {
	req := &engine.Request{
		ID:      newID(),
		Time:    time.Now().UTC(),
		Method:  r.Method,
		Host:    r.Host,
		Proto:   r.Proto,
		Scheme:  "http",
		Headers: make(map[string]string, len(r.Header)+1),
	}
	if r.TLS != nil {
		req.Scheme = "https"
	}
	if strings.HasPrefix(r.RequestURI, "/") {
		req.Path, req.Query, _ = strings.Cut(r.RequestURI, "?")
	} else {
		req.Path, req.Query = r.URL.EscapedPath(), r.URL.RawQuery
	}
	for k, v := range r.Header {
		req.Headers[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	req.Headers["host"] = r.Host

	req.ClientIP = peer.String()
	if !trustedPeer {
		s.noteUntrustedForwarding(r, peer)
	}
	if trustedPeer {
		if ip := clientFromXFF(r.Header.Values("X-Forwarded-For"), s.cfg); ip.IsValid() {
			req.ClientIP = ip.String()
		}
	}
	if trustedPeer && s.cfg.GeoIP.Header != "" {
		req.Client.Country = geo.Normalize(r.Header.Get(s.cfg.GeoIP.Header))
	}
	if req.Client.Country == "" && s.Geo != nil {
		if ip, err := netip.ParseAddr(req.ClientIP); err == nil {
			req.Client.Country = s.Geo.Country(ip)
		}
	}

	if h := helloFrom(r.Context()); h != nil {
		req.TLS = engine.TLSInfo{
			Source:      "edge",
			Present:     true,
			JA4:         fingerprint.JA4(h),
			Version:     tlsVersionName(r.TLS),
			SNI:         h.ServerName,
			GREASE:      h.HasGREASE(),
			CipherCount: len(h.CipherSuites),
		}
		if len(h.ALPN) > 0 {
			req.TLS.ALPN = h.ALPN[0]
		}
	} else if r.TLS != nil {
		// TLS terminated here, but the ClientHello could not be parsed.
		req.TLS = engine.TLSInfo{Source: "edge", Present: true, Version: tlsVersionName(r.TLS)}
	} else if trustedPeer && s.cfg.JA4Header != "" {
		if ja4 := r.Header.Get(s.cfg.JA4Header); ja4 != "" {
			req.TLS = engine.TLSInfo{Source: "header", Present: true, JA4: ja4, ALPN: alpnFromJA4(ja4)}
		}
	}
	return req
}

// noteUntrustedForwarding logs (once per peer, for a bounded number of
// peers) when a peer that is not in trusted_proxies sends forwarding
// headers. Clients sometimes do that, but a proxy or load balancer missing
// from trusted_proxies does it on every request, and then all its clients
// share one address and one reputation.
func (s *Server) noteUntrustedForwarding(r *http.Request, peer netip.Addr) {
	if r.Header.Get("X-Forwarded-For") == "" && r.Header.Get("Forwarded") == "" {
		return
	}
	s.Counters.UntrustedForwarded.Add(1)
	if s.warned.Load() >= 100 {
		return
	}
	if _, seen := s.warnedPeers.LoadOrStore(peer, struct{}{}); !seen {
		s.warned.Add(1)
		s.log.Warn("peer sends X-Forwarded-For but is not in trusted_proxies; if it is your proxy or load balancer, add it, otherwise all its clients share one address",
			"peer", peer.String())
	}
}

// clientFromXFF walks X-Forwarded-For from the right, skipping trusted
// proxies; the first untrusted address is the real client. Taking the
// leftmost entry instead would let any client spoof its address.
func clientFromXFF(values []string, cfg *config.Config) netip.Addr {
	var hops []string
	for _, v := range values {
		hops = append(hops, strings.Split(v, ",")...)
	}
	var last netip.Addr
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		last = a.Unmap()
		if !cfg.Trusted(last) {
			return last
		}
	}
	return last
}

func alpnFromJA4(ja4 string) string {
	if len(ja4) < 10 {
		return ""
	}
	switch ja4[8:10] {
	case "h2":
		return "h2"
	case "h1":
		return "http/1.1"
	}
	return ""
}

func tlsVersionName(cs *tls.ConnectionState) string {
	if cs == nil {
		return ""
	}
	return fingerprint.VersionName(cs.Version)
}

func peerAddr(remote string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap()
	}
	host, _, _ := net.SplitHostPort(remote)
	a, _ := netip.ParseAddr(host)
	return a.Unmap()
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// statusRecorder remembers the status code written to the client.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) code() int {
	if s.status == 0 {
		return http.StatusOK
	}
	return s.status
}

// Flush supports streaming responses (server-sent events etc.).
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
