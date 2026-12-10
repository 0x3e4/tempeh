package edge

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/0x3e4/tempeh/internal/cache"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/markdown"
	"github.com/0x3e4/tempeh/internal/netguard"
	"github.com/0x3e4/tempeh/internal/robots"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// upstream is one place requests go: the main upstream, or a route's. It
// has one address or several that serve the same sites; requests take
// them in turn (see RoundTrip).
// The waits for an upstream unless timeout says otherwise.
const (
	defaultConnectTimeout  = 30 * time.Second
	defaultResponseTimeout = 60 * time.Second
	// A WebSocket silent this long either way is closed: one left behind
	// would hold its upstream connection for good.
	defaultIdleTimeout = 10 * time.Minute
)

type upstream struct {
	target *url.URL // the first address: the path every request keeps
	// holdOf says what an address is held in (drain, maintenance, or "").
	holdOf func(addr string) string
	// method, slowStart, sticky and cookie are its balance (setBalance).
	method, sticky, cookie string
	slowStart              time.Duration
	// key is the key the sticky cookie names addresses under (cookieID):
	// the challenge key, which every worker shares.
	key func() *[]byte
	// response, read and idle are its timeouts (config.Timeouts): response
	// resolved, read and idle 0 for the defaults (limits.read_timeout,
	// never).
	response, read, idle time.Duration
	targets              []*target
	host                 string // the Host it is sent; empty keeps the client's
	// ownHost: Host is the address's own name (config.Route.Host
	// "upstream"), whichever address a request goes to.
	ownHost bool
	next    atomic.Uint64
	order   []int // the addresses that are no backup, in turn by weight (schedule)
	health  config.Health
	failFor time.Duration
	log     *slog.Logger
	proxy   *httputil.ReverseProxy
	// client asks the upstream itself (robots.txt, OpenAPI documents). It
	// follows no redirect.
	client *http.Client
	robots func(ctx context.Context, host string) (*robots.File, error)
	// cacheID tells its answers apart from another upstream's in the cache:
	// its addresses.
	cacheID string
}

// sendHost is the Host the upstream gets for a request naming host.
func (u *upstream) sendHost(host string) string {
	if u.host != "" {
		return u.host
	}
	return host
}

// newUpstream builds the way to one upstream, at one address or several.
// host is config.Route.Host. guarded refuses connections to the addresses
// RefusedRouteAddr names, on every dial: for routes added at runtime, whose
// names may resolve to anything, now or later.
func (s *Server) newUpstream(addrs config.Upstreams, health config.Health, host string, sniFromHost bool, verify string, pq bool, guarded bool, timeout config.Timeouts) (*upstream, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no upstream address")
	}
	var control func(string, string, syscall.RawConn) error
	if guarded {
		control = s.routeControl
	}
	u := &upstream{host: host, failFor: s.cfg.UpstreamFailTimeout, log: s.log, health: health,
		holdOf: s.heldState, key: s.challengeKey.Load,
		response: cmp.Or(timeout.Response, defaultResponseTimeout), read: timeout.Read, idle: timeout.Idle}
	if u.failFor <= 0 {
		u.failFor = 10 * time.Second
	}
	for _, a := range addrs {
		t, err := url.Parse(a.URL)
		if err != nil || t.Scheme == "" || t.Host == "" {
			return nil, fmt.Errorf("invalid upstream %q", a.URL)
		}
		if pq && t.Scheme != "https" {
			// A route kept from before upstream_post_quantum: require:
			// unused rather than plain text.
			return nil, fmt.Errorf("upstream %q: post_quantum: require needs https://", t.Host)
		}
		if verify != config.TLSVerifyFull && t.Scheme == "https" {
			s.log.Warn("upstream certificates are not fully checked", "upstream", t.Host, "tls_verify", verify)
		}
		tg := &target{url: t, rt: upstreamTransport(t, sniFromHost, verify, pq, nil, control, timeout.Connect), weight: max(a.Weight, 1), backup: a.Backup,
			grpcRT: grpcTransport(t, sniFromHost, verify, pq, nil, control, timeout.Connect)}
		tg.addr, _ = state.ServerAddress(a.URL)
		tg.checkRT, tg.checkURL = tg.rt, t
		if health.Path != "" && health.Port != 0 {
			c := *t
			c.Host = net.JoinHostPort(t.Hostname(), strconv.Itoa(health.Port))
			tg.checkRT, tg.checkURL = upstreamTransport(&c, sniFromHost, verify, pq, nil, control, timeout.Connect), &c
		}
		u.targets = append(u.targets, tg)
	}
	u.target = u.targets[0].url
	for _, t := range u.targets {
		u.cacheID += t.url.String() + " "
	}
	u.order = schedule(u.targets)
	if host == "upstream" {
		u.host, u.ownHost = u.target.Host, true
	}
	u.client = &http.Client{Transport: u, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if s.cfg.Robots.Enabled {
		// Straight from the upstream, as a crawler would see the file. A
		// redirect is not followed: it leaves the host unknown.
		u.robots = robots.Fetcher(u.client, u.target.Scheme+"://"+u.target.Host)
	}
	u.proxy = &httputil.ReverseProxy{
		// The cache answers what it holds before an address is picked.
		Transport: &cache.Transport{Next: u, Store: s.cache, Background: cacheBackground},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Opaque = ""               // only the path the rules judged (oddTarget refuses one anyway)
			pr.SetURL(u.target)                  // the address RoundTrip picks replaces its scheme and host
			pr.Out.Host = u.sendHost(pr.In.Host) // upstream virtual hosts keep working
			rc := pr.In.Context().Value(reqKey{}).(*reqCtx)
			// Keep the chain from trusted proxies (all header lines: some
			// proxies add a line instead of appending), then add the peer.
			// Without a required proof (proxy_proof) the chain is the sender's
			// own words up to the CDN's address: that address is the client.
			switch xff := pr.In.Header.Values("X-Forwarded-For"); {
			case len(xff) > 0 && rc.vouched:
				pr.Out.Header.Set("X-Forwarded-For", strings.Join(xff, ", "))
			case rc.trustedPeer && !rc.vouched:
				pr.Out.Header.Set("X-Forwarded-For", rc.req.ClientIP)
			}
			pr.SetXForwarded()
			h := pr.Out.Header
			if rc.req.Scheme == "https" { // a trusted proxy in front terminated TLS
				h.Set("X-Forwarded-Proto", "https")
			}
			if rc.markdown != nil {
				markdown.AskUpstream(h) // the whole page, as HTML or the upstream's own Markdown
			}
			if rc.login != nil && rc.login.ReadsBody() {
				// An answer tempeh can read: a client asking for one compressed
				// otherwise (br, zstd) would hide its failed logins.
				h.Set("Accept-Encoding", "identity")
			}
			if r := rc.route.route; r != nil && r.strip != "" {
				// Where the upstream is mounted, for an app that writes its
				// own links (Spring, ASP.NET, many more read it). A trusted
				// proxy in front may have taken a prefix off already.
				prefix := r.strip
				if in := pr.In.Header.Get("X-Forwarded-Prefix"); in != "" && rc.trustedPeer {
					prefix = strings.TrimSuffix(in, "/") + prefix
				}
				h.Set("X-Forwarded-Prefix", prefix)
			}
			h.Set("X-Real-IP", rc.req.ClientIP)
			if lim := s.limits.Load(); lim != nil && lim.networkFor != nil {
				tellUpstream(h, lim.networkFor(stats.Host(pr.In.Host)), lim.countryHeaders, rc.req)
			}
			h.Set(edgeClientHeader, edgeToken+" "+rc.req.ClientIP) // for a route to tempeh's own listener (fromOwnEdge)
			h.Set("X-Tempeh-Request-Id", rc.req.ID)
			h.Set("X-Tempeh-Score", strconv.Itoa(rc.decision.Score))
			h.Set("X-Tempeh-Category", rc.req.Client.Category)
			if rc.req.TLS.JA4 != "" {
				h.Set("X-Tempeh-JA4", rc.req.TLS.JA4)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if err := switchedAsAsked(resp); err != nil {
				// Refused here, the reverse proxy closes the body, which
				// ends its in-flight count; refused later, it would not.
				return err
			}
			u.keepRedirect(resp)
			rc, _ := resp.Request.Context().Value(reqKey{}).(*reqCtx)
			restorePrefix(resp, rc) // after keepRedirect: the visitor's host is the site's
			if rc != nil && rc.stickCookie != "" {
				resp.Header.Add("Set-Cookie", rc.stickCookie) // the visitor's own: never kept
			}
			if err := s.checkResponse(resp); err != nil {
				return err
			}
			s.searchLink(resp, rc)
			s.markdownAnswer(resp, rc) // what was checked is what came; only its form is the agent's
			return nil
		},
		ErrorHandler: s.upstreamError,
	}
	return u, nil
}

// switchedAsAsked refuses a 101 answer the reverse proxy would refuse
// itself: one that switches to no protocol, to one that is not printable
// ASCII, or to another than the request asked for ("websocket, x" asked,
// "websocket" answered). httputil refuses such an answer without closing
// its body, so the address's in-flight count would never end.
func switchedAsAsked(resp *http.Response) error {
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Request == nil {
		return nil
	}
	want, got := upgradeOf(resp.Request.Header), upgradeOf(resp.Header)
	if got == "" || !printableASCII(got) || !printableASCII(want) || !strings.EqualFold(want, got) {
		return fmt.Errorf("upstream switched to %q when %q was asked for", got, want)
	}
	return nil
}

// upgradeOf is the protocol a header asks for or switches to, as httputil
// reads it.
func upgradeOf(h http.Header) string {
	if !httpguts.HeaderValuesContainsToken(h["Connection"], "Upgrade") {
		return ""
	}
	return h.Get("Upgrade")
}

// printableASCII mirrors httputil's check. Checked first, it also keeps
// strings.EqualFold to the ASCII folding httputil uses (no Kelvin sign as
// k).
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// keepRedirect turns a redirect to the name the upstream was sent into one
// to the name the client asked for, so a visitor stays behind tempeh.
func (u *upstream) keepRedirect(resp *http.Response) {
	if u.host == "" {
		return
	}
	rc, _ := resp.Request.Context().Value(reqKey{}).(*reqCtx)
	loc, err := url.Parse(resp.Header.Get("Location"))
	if rc == nil || err != nil || !u.sentName(loc.Host) {
		return
	}
	loc.Host = rc.req.Host
	if rc.req.Scheme != "" && loc.Scheme != "" {
		loc.Scheme = rc.req.Scheme
	}
	resp.Header.Set("Location", loc.String())
}

// sentName reports whether name is a Host the upstream was sent: the one
// set, or with ownHost any of its addresses' names.
func (u *upstream) sentName(name string) bool {
	if !u.ownHost {
		return strings.EqualFold(name, u.host)
	}
	return slices.ContainsFunc(u.targets, func(t *target) bool { return strings.EqualFold(name, t.url.Host) })
}

// MainUpstream is where requests go that no route takes.
func (s *Server) MainUpstream() string { return s.upstream.addresses() }

// addresses lists an upstream's addresses without credentials, comma
// separated.
func (u *upstream) addresses() string {
	out := make([]string, len(u.targets))
	for i, t := range u.targets {
		out[i] = redactedURL(t.url)
	}
	return strings.Join(out, ", ")
}

func redactedURL(u *url.URL) string {
	c := *u
	c.User, c.RawQuery, c.Fragment = nil, "", ""
	return c.String()
}

// upstreamTransport is how requests reach an upstream. With sniFromHost (an
// https upstream that keeps a certificate per site, such as nginx with
// listen 443 ssl behind tempeh), every connection goes to the upstream's
// address but asks for the request's host name in the TLS handshake, and
// the certificate is checked against that name. Connections are pooled per
// site. verify says how much of the certificate is checked. roots is nil
// outside tests: the system's. control, if set, sees every address dialed.
func upstreamTransport(target *url.URL, sniFromHost bool, verify string, pq bool, roots *x509.CertPool, control func(string, string, syscall.RawConn) error, connect time.Duration) http.RoundTripper {
	return newTransport(target, sniFromHost, verify, pq, roots, control, connect, false)
}

// grpcTransport is upstreamTransport for gRPC calls (network.grpc): HTTP/2
// only, without TLS (h2c, with prior knowledge) to an http:// address,
// over TLS to an https:// one, the site's name in the handshake with
// sniFromHost too. An upstream that speaks no HTTP/2 fails the call,
// which no gRPC server would have answered over HTTP/1.1 either.
func grpcTransport(target *url.URL, sniFromHost bool, verify string, pq bool, roots *x509.CertPool, control func(string, string, syscall.RawConn) error, connect time.Duration) http.RoundTripper {
	return newTransport(target, sniFromHost, verify, pq, roots, control, connect, true)
}

func newTransport(target *url.URL, sniFromHost bool, verify string, pq bool, roots *x509.CertPool, control func(string, string, syscall.RawConn) error, connect time.Duration, h2 bool) http.RoundTripper {
	connect = cmp.Or(connect, defaultConnectTimeout)
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns = 512
	t.MaxIdleConnsPerHost = 256
	// The wait for the response headers is per request (roundTripWithin):
	// a route may wait longer than its backend.
	t.TLSHandshakeTimeout = connect
	port := target.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(target.Hostname(), port)
	dialer := &net.Dialer{Timeout: connect, KeepAlive: 30 * time.Second, Control: control}
	dial := trackedDial(dialer.DialContext) // noted, for a route to tempeh's own listener (fromOwnEdge)
	t.DialContext = dial
	// Each handshake noted as a link; with pq, a classical one refused.
	link := func(c *tls.Config) *tls.Config {
		if pq {
			tlslink.RequirePostQuantum(c)
		}
		return tlslink.Config(tlslink.Upstream, addr, c)
	}
	switch verify {
	case config.TLSVerifyIgnoreExpiry:
		// The check needs the name the connection is for, which a dial
		// knows and a shared tls.Config doesn't.
		t.DialTLSContext = func(ctx context.Context, network, to string) (net.Conn, error) {
			name, _, err := net.SplitHostPort(to)
			if err != nil {
				return nil, err
			}
			raw, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			c := &tls.Config{ServerName: name, InsecureSkipVerify: true, // VerifyConnection checks instead
				VerifyConnection: ignoreExpiry(name, roots), MinVersion: tls.VersionTLS12}
			if h2 {
				c.NextProtos = []string{"h2"} // the transport takes the connection as HTTP/2 when it was agreed
			}
			conn := tls.Client(raw, link(c))
			if err := conn.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return conn, nil
		}
		t.ForceAttemptHTTP2 = false
	case config.TLSVerifyOff:
		t.TLSClientConfig = link(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) // the operator's choice
	default:
		// Not the clone's, which may offer HTTP/2 already: sniFromHost
		// turns it off. ForceAttemptHTTP2 offers it again otherwise.
		t.TLSClientConfig = link(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
	}
	if h2 {
		p := new(http.Protocols)
		if target.Scheme == "https" {
			p.SetHTTP2(true)
		} else {
			p.SetUnencryptedHTTP2(true)
		}
		t.Protocols = p
	}
	if !sniFromHost {
		return t
	}
	if t.DialTLSContext == nil {
		t.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, addr)
		}
	}
	if !h2 {
		// HTTP/1.1, as to a plain upstream.
		t.ForceAttemptHTTP2 = false
		t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return siteNames{next: t, port: port}
}

// RefusedRouteAddr says why a guarded route (one the dashboard or the admin
// API added: guarded: true in tempeh.yaml, or kept in the data directory)
// may not connect to ip, or "" if it may: netguard.Refused. Whoever may
// change the dashboard may publish what tempeh reaches, but not instance
// metadata nor tempeh's own listeners. A route written by hand without
// guarded may go anywhere.
func RefusedRouteAddr(ip netip.Addr) string { return netguard.Refused(ip) }

// routeDialControl refuses, after the name was resolved (so a name that
// resolves to something else later, DNS rebinding, is caught too), a
// connection RefusedRouteAddr refuses, and one to own: tempeh's listen,
// admin and dashboard ports on any address of this host, where the
// dashboard answers without a login. What allowed (upstream_allow, as in
// effect now) names goes through; one of tempeh's own ports only where an
// entry names that address and port, never by an address or a network.
func routeDialControl(own []string, allowed func() config.Allow) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		var allow config.Allow
		if allowed != nil {
			allow = allowed()
		}
		ip, port := ap.Addr().Unmap(), strconv.Itoa(int(ap.Port()))
		if slices.Contains(own, port) && localAddr(ip) {
			if allow.AllowsExactly(ap) {
				return nil
			}
			return fmt.Errorf("route refused: %s is tempeh's own port on this host", address)
		}
		if allow.Allows(ap) {
			return nil
		}
		if why := RefusedRouteAddr(ip); why != "" {
			return fmt.Errorf("route refused: %s is %s", ip, why)
		}
		return nil
	}
}

// ownPorts are the ports tempeh listens on.
func ownPorts(cfg *config.Config) []string {
	var out []string
	for _, l := range []string{cfg.Listen.HTTP, cfg.Listen.HTTPS, cfg.Admin.Listen, cfg.Dashboard.Listen} {
		if _, port, err := net.SplitHostPort(l); err == nil && port != "" {
			out = append(out, port)
		}
	}
	return out
}

// localAddr reports whether ip is an address of one of this host's
// interfaces.
func localAddr(ip netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // can't tell: refuse
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if own, ok := netip.AddrFromSlice(n.IP); ok && own.Unmap() == ip.Unmap() {
				return true
			}
		}
	}
	return false
}

// ignoreExpiry checks a certificate like a TLS client does, as of a moment
// when none of it had expired: the chain and the name still have to be
// right, and only dates in the past are forgiven.
func ignoreExpiry(name string, roots *x509.CertPool) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("the upstream sent no certificate")
		}
		opts := x509.VerifyOptions{Roots: roots, DNSName: name, Intermediates: x509.NewCertPool(), CurrentTime: time.Now()}
		for i, c := range cs.PeerCertificates {
			if i > 0 {
				opts.Intermediates.AddCert(c)
			}
			if opts.CurrentTime.After(c.NotAfter) {
				opts.CurrentTime = c.NotAfter
			}
		}
		_, err := cs.PeerCertificates[0].Verify(opts)
		return err
	}
}

// siteNames sends each request to the site it names: the URL carries the
// Host, so the transport asks for it in the handshake and pools by it.
type siteNames struct {
	next http.RoundTripper
	port string
}

var errNoSiteName = errors.New("upstream_sni_from_host: the request names no site")

func (s siteNames) RoundTrip(r *http.Request) (*http.Response, error) {
	name := stats.Host(r.Host)
	if name == "" {
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, errNoSiteName
	}
	u := *r.URL
	u.Host = net.JoinHostPort(name, s.port)
	out := r.WithContext(r.Context())
	out.URL = &u
	return s.next.RoundTrip(out)
}

// closeIdle closes the idle connections of an upstream no route uses any
// more; requests on their way finish on theirs.
func (u *upstream) closeIdle() {
	if u == nil {
		return
	}
	type idler interface{ CloseIdleConnections() }
	for _, t := range u.targets {
		for _, rt := range []http.RoundTripper{t.rt, t.grpcRT, t.checkRT} {
			if c, ok := rt.(idler); ok {
				c.CloseIdleConnections()
			}
		}
	}
}

// CloseIdleConnections closes those of the transport underneath (closeIdle).
func (s siteNames) CloseIdleConnections() {
	if c, ok := s.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}
