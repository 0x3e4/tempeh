package config

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/policy"
)

// Backend is an upstream with a name: the addresses that serve the same
// sites, how they are checked and asked. Routes send requests to it by
// its name; every route naming it shares its health checks.
type Backend struct {
	Upstream Upstreams `yaml:"upstream"`
	Health   Health    `yaml:"health"`
	// Host, SNIFromHost, TLSVerify and PostQuantum as for a route.
	Host        string `yaml:"host"`
	SNIFromHost bool   `yaml:"sni_from_host"`
	TLSVerify   string `yaml:"tls_verify"`
	PostQuantum string `yaml:"post_quantum"`
	// Timeout bounds the waits for its addresses (connect) and for the
	// requests that go there; a route can wait longer or less.
	Timeout Timeouts `yaml:"timeout"`
	// Balance spreads the requests over its addresses.
	Balance Balance `yaml:"balance"`
	// Guarded as for a route.
	Guarded bool `yaml:"guarded"`
}

// RouteList is a host's routes: in tempeh.yaml one route, or a list whose
// first match takes a request.
type RouteList []Route

// UnmarshalYAML takes one route (a mapping) or a list of them. Keys a
// route does not have are refused, as everywhere in tempeh.yaml: a typo
// must not leave a condition out unnoticed.
func (l *RouteList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.MappingNode:
		var r Route
		if err := strictDecode(n, &r); err != nil {
			return err
		}
		*l = RouteList{r}
		return nil
	case yaml.SequenceNode:
		var list []Route
		if err := strictDecode(n, &list); err != nil {
			return err
		}
		*l = list
		return nil
	}
	return fmt.Errorf("line %d: a route, or a list of routes", n.Line)
}

// strictDecode decodes n into v refusing unknown keys, which Node.Decode
// does not: through a decoder of its own, naming the line n starts at.
func strictDecode(n *yaml.Node, v any) error {
	data, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("routes, line %d: %w", n.Line, err)
	}
	return nil
}

// MaxRoutesPerHost bounds a host's list: every request for the host goes
// through it in order.
const MaxRoutesPerHost = 100

var (
	backendName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	methodName  = regexp.MustCompile(`^[A-Z][A-Z-]{0,31}$`)
)

// own is the route's own upstream, as a backend.
func (r *Route) own() Backend {
	return Backend{Upstream: r.Upstream, Health: r.Health, Host: r.Host, SNIFromHost: r.SNIFromHost, TLSVerify: r.TLSVerify, PostQuantum: r.PostQuantum, Timeout: r.Timeout, Balance: r.Balance}
}

// Conditional says the route picks requests: it has a path, methods or when.
func (r *Route) Conditional() bool {
	return r.Path != "" || len(r.Methods) > 0 || r.When != ""
}

// check validates a backend (of backends, or a route's own) and fills in
// its defaults.
func (b *Backend) check(key, defaultVerify, defaultPQ string) error {
	if err := b.Upstream.check(key+": upstream", false); err != nil {
		return err
	}
	if b.SNIFromHost {
		if err := b.Upstream.check(key+": sni_from_host needs an https:// upstream", true); err != nil {
			return err
		}
	}
	if err := b.Health.check(key+": health", b.SNIFromHost); err != nil {
		return err
	}
	if err := b.Timeout.check(key+": timeout", true); err != nil {
		return err
	}
	if err := b.Balance.check(key + ": balance"); err != nil {
		return err
	}
	if err := checkSendHost(key+": host", b.Host); err != nil {
		return err
	}
	if b.PostQuantum == "" {
		b.PostQuantum = defaultPQ
	}
	if b.PostQuantum != "" {
		if err := checkPostQuantum(key+": post_quantum", b.PostQuantum); err != nil {
			return err
		}
	}
	if b.PostQuantum == PostQuantumRequire {
		if err := b.Upstream.check(key+": post_quantum: require needs an https:// upstream", true); err != nil {
			return err
		}
	}
	if b.TLSVerify == "" {
		b.TLSVerify = defaultVerify
	}
	return checkTLSVerify(key+": tls_verify", b.TLSVerify)
}

func (c *Config) checkBackends() error {
	for name, b := range c.Backends {
		if !backendName.MatchString(name) {
			return fmt.Errorf("backends: %q: a name of lowercase letters, digits, '.', '_' and '-', up to 63", name)
		}
		if err := b.check("backends: "+name, c.UpstreamTLSVerify, c.UpstreamPostQuantum); err != nil {
			return err
		}
		c.Backends[name] = b
	}
	return nil
}

// RouteKey normalizes a routes key (a host name or *.domain).
func RouteKey(host string) (string, error) {
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if key == "" || strings.ContainsAny(key, ":/ ") || strings.Contains(key[1:], "*") || (strings.HasPrefix(key, "*") && !strings.HasPrefix(key, "*.")) {
		return "", fmt.Errorf("%q: use a host name or *.domain", host)
	}
	return key, nil
}

// checkRouteList validates a host's routes and normalizes the host, the
// key it is found under, and each route's path, methods and name.
func (c *Config) checkRouteList(host string, list RouteList) (string, RouteList, error) {
	key, err := RouteKey(host)
	if err != nil {
		return "", nil, err
	}
	if len(list) == 0 || len(list) > MaxRoutesPerHost {
		return "", nil, fmt.Errorf("%s: 1 to %d routes", key, MaxRoutesPerHost)
	}
	out := make(RouteList, len(list))
	for i, r := range list {
		at := key
		if len(list) > 1 {
			at = fmt.Sprintf("%s, route %d", key, i+1)
		}
		if r, err = c.checkRoute(at, r); err != nil {
			return "", nil, err
		}
		out[i] = r
	}
	return key, out, nil
}

func (c *Config) checkRoute(at string, r Route) (Route, error) {
	if r.Path != "" {
		p, err := RoutePath(r.Path)
		if err != nil {
			return r, fmt.Errorf("%s: path: %w", at, err)
		}
		r.Path = p
	}
	if err := r.Timeout.check(at+": timeout", r.Backend == ""); err != nil {
		return r, err
	}
	if r.StripPrefix && (r.Path == "" || r.Path == "/") {
		return r, fmt.Errorf("%s: strip_prefix takes the route's path off: give it a path other than /", at)
	}
	for i, m := range r.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if !methodName.MatchString(m) {
			return r, fmt.Errorf("%s: methods: %q is no HTTP method", at, r.Methods[i])
		}
		r.Methods[i] = m
	}
	if r.When != "" {
		if _, err := policy.CompileCondition(r.When); err != nil {
			return r, fmt.Errorf("%s: when: %w", at, err)
		}
	}
	switch {
	case r.Backend != "":
		if r.own().Upstream != nil || r.Health.set() || r.Host != "" || r.SNIFromHost || r.TLSVerify != "" || r.PostQuantum != "" || r.Balance != (Balance{}) || r.Guarded {
			return r, fmt.Errorf("%s: backend %q or an upstream of the route's own, not both (host, health, sni_from_host, tls_verify, post_quantum, balance and guarded belong to the backend)", at, r.Backend)
		}
		if _, ok := c.Backends[r.Backend]; !ok {
			return r, fmt.Errorf("%s: backend %q is not in backends", at, r.Backend)
		}
		if r.Name == "" {
			r.Name = r.Backend
		}
	default:
		b := r.own()
		if err := b.check(at, c.UpstreamTLSVerify, c.UpstreamPostQuantum); err != nil {
			return r, err
		}
		r.Upstream, r.Health, r.Host, r.SNIFromHost, r.TLSVerify, r.PostQuantum = b.Upstream, b.Health, b.Host, b.SNIFromHost, b.TLSVerify, b.PostQuantum
	}
	if r.Name != "" && !backendName.MatchString(r.Name) {
		return r, fmt.Errorf("%s: name %q: lowercase letters, digits, '.', '_' and '-', up to 63", at, r.Name)
	}
	return r, nil
}

// RoutePath checks a route's path and returns it without a trailing
// slash: a plain path, no query, escapes, or dot segments, since requests
// are matched on their path both as sent and normalized.
func RoutePath(p string) (string, error) {
	switch {
	case !strings.HasPrefix(p, "/"):
		return "", fmt.Errorf("%q must start with /", p)
	case strings.ContainsAny(p, "?#%\\;* \t\r\n"):
		return "", fmt.Errorf("%q: a plain path (no ?, #, %%, \\, ;, * or spaces)", p)
	case strings.Contains(p, "//"):
		return "", fmt.Errorf("%q has an empty segment", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("%q has a dot segment", p)
		}
	}
	if p != "/" {
		p = strings.TrimSuffix(p, "/")
	}
	return p, nil
}

// CheckRoute validates a single route of a host's own upstream, as the
// dashboard adds them, and normalizes the host.
func CheckRoute(host string, r Route, defaultVerify, defaultPQ string) (string, Route, error) {
	key, err := RouteKey(host)
	if err != nil {
		return "", r, err
	}
	b := r.own()
	if err := b.check(key, defaultVerify, defaultPQ); err != nil {
		return "", r, err
	}
	r.Upstream, r.Health, r.Host, r.SNIFromHost, r.TLSVerify, r.PostQuantum = b.Upstream, b.Health, b.Host, b.SNIFromHost, b.TLSVerify, b.PostQuantum
	return key, r, nil
}

// Timeouts bound how long tempeh waits on an upstream and on a visitor
// (docs "Timeouts"). 0 keeps the default, or what the backend says.
type Timeouts struct {
	// Connect bounds connecting to an address and the TLS handshake
	// (default 30s). It belongs to the addresses: a backend's, or a
	// route's own upstream's.
	Connect time.Duration `yaml:"connect"`
	// Response bounds the wait for the upstream's response headers
	// (default 60s); what follows them may take as long as it takes.
	Response time.Duration `yaml:"response"`
	// Read bounds reading the visitor's request, its body included
	// (default limits.read_timeout): a long upload needs more.
	Read time.Duration `yaml:"read"`
	// Idle closes an upgraded connection (a WebSocket) that carried
	// nothing either way for this long (default: never).
	Idle time.Duration `yaml:"idle"`
}

// check validates the timeouts; connect only where addresses are given.
func (t Timeouts) check(key string, connect bool) error {
	if t.Connect != 0 && !connect {
		return fmt.Errorf("%s: connect belongs to the backend's addresses", key)
	}
	for _, c := range []struct {
		name     string
		v        time.Duration
		min, max time.Duration
	}{
		{"connect", t.Connect, 100 * time.Millisecond, 5 * time.Minute},
		{"response", t.Response, time.Second, 24 * time.Hour},
		{"read", t.Read, time.Second, 24 * time.Hour},
		{"idle", t.Idle, time.Second, 24 * time.Hour},
	} {
		if c.v != 0 && (c.v < c.min || c.v > c.max) {
			return fmt.Errorf("%s: %s must be %s to %s", key, c.name, c.min, c.max)
		}
	}
	return nil
}

// String lists the timeouts set ("response 10m, read 30m"); "" for none.
func (t Timeouts) String() string {
	var parts []string
	for _, c := range []struct {
		name string
		v    time.Duration
	}{{"connect", t.Connect}, {"response", t.Response}, {"read", t.Read}, {"idle", t.Idle}} {
		if c.v > 0 {
			parts = append(parts, c.name+" "+shortDuration(c.v))
		}
	}
	return strings.Join(parts, ", ")
}

// shortDuration writes d without the zero units Go adds: 10m, 1h, 1h30m.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}

// Balance says how requests are spread over an upstream's addresses
// (docs "Balancing").
type Balance struct {
	// Method is round_robin (the default: in turn, by weight) or
	// least_conn (the address with the fewest requests in flight for its
	// weight).
	Method string `yaml:"method"`
	// SlowStart gives an address that comes back (it failed, or failed
	// its health check) a growing share over this long, from a twentieth
	// to all of it; 0: all at once.
	SlowStart time.Duration `yaml:"slow_start"`
	// Sticky keeps a visitor on one address: cookie (tempeh sets one
	// naming the address by a hash) or client (by the client's address);
	// "": none.
	Sticky string `yaml:"sticky"`
	// Cookie names the cookie of sticky: cookie (default tempeh_srv, or
	// tempeh_srv_ and the backend's name).
	Cookie string `yaml:"cookie"`
}

// Balancing methods and sticky kinds.
const (
	BalanceRoundRobin = "round_robin"
	BalanceLeastConn  = "least_conn"
	StickyCookie      = "cookie"
	StickyClient      = "client"
)

func (b Balance) check(key string) error {
	switch b.Method {
	case "", BalanceRoundRobin, BalanceLeastConn:
	default:
		return fmt.Errorf("%s: method must be %s or %s", key, BalanceRoundRobin, BalanceLeastConn)
	}
	if b.SlowStart != 0 && (b.SlowStart < time.Second || b.SlowStart > time.Hour) {
		return fmt.Errorf("%s: slow_start must be 1s to 1h", key)
	}
	switch b.Sticky {
	case "", StickyCookie, StickyClient:
	default:
		return fmt.Errorf("%s: sticky must be %s or %s", key, StickyCookie, StickyClient)
	}
	if b.Cookie != "" {
		if b.Sticky != StickyCookie {
			return fmt.Errorf("%s: cookie names the cookie of sticky: cookie", key)
		}
		if err := checkCookieName(key+": cookie", b.Cookie); err != nil {
			return err
		}
	}
	return nil
}

// String says how the balance differs from the default ("least_conn,
// slow start 30s, sticky cookie"); "" for none.
func (b Balance) String() string {
	var parts []string
	if b.Method != "" && b.Method != BalanceRoundRobin {
		parts = append(parts, b.Method)
	}
	if b.SlowStart > 0 {
		parts = append(parts, "slow start "+shortDuration(b.SlowStart))
	}
	if b.Sticky != "" {
		parts = append(parts, "sticky "+b.Sticky)
	}
	return strings.Join(parts, ", ")
}

// checkSendHost checks the Host an upstream is sent: empty, "upstream", or
// a name (with a port) on one line, no path.
func checkSendHost(key, h string) error {
	if h == "" || h == "upstream" {
		return nil
	}
	if len(h) > 255 || strings.ContainsAny(h, "/?#@\\") || strings.IndexFunc(h, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
		return fmt.Errorf("%s: %q: a host name (with a port), \"upstream\", or nothing", key, h)
	}
	return nil
}

// Allow is upstream_allow: what a guarded route may connect to anyway.
type Allow struct {
	Nets  []netip.Prefix
	Ports []netip.AddrPort
}

// AllowsExactly reports whether an entry names ap, address and port.
func (a Allow) AllowsExactly(ap netip.AddrPort) bool {
	ip := ap.Addr().Unmap()
	for _, p := range a.Ports {
		if p.Addr().Unmap() == ip && p.Port() == ap.Port() {
			return true
		}
	}
	return false
}

// Allows reports whether a guarded connection to ap is let through: an
// entry names it, or its address, or a network that holds it.
func (a Allow) Allows(ap netip.AddrPort) bool {
	ip := ap.Addr().Unmap()
	if a.AllowsExactly(ap) {
		return true
	}
	for _, n := range a.Nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// UpstreamAllowed is upstream_allow, read.
func (c *Config) UpstreamAllowed() Allow { return c.upstreamAllow }

func parseAllow(list []string) (Allow, error) {
	var a Allow
	for _, s := range list {
		s = strings.TrimSpace(s)
		if ap, err := netip.ParseAddrPort(s); err == nil && ap.Port() != 0 {
			a.Ports = append(a.Ports, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			if p.Bits() == 0 {
				return Allow{}, fmt.Errorf("upstream_allow: %q would let guarded routes reach everything: name the addresses", s)
			}
			a.Nets = append(a.Nets, p.Masked())
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			a.Nets = append(a.Nets, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
			continue
		}
		return Allow{}, fmt.Errorf("upstream_allow: %q: an address with a port (127.0.0.1:3000, [::1]:3000), an address, or a network (10.0.0.0/8); names are not taken, as the check comes after they are resolved", s)
	}
	return a, nil
}

// checkStickyCookies refuses a sticky cookie named as one of tempeh's own:
// tempeh takes the sticky cookie off what goes upstream, so the visitor or
// clearance cookie would be lost.
func (c *Config) checkStickyCookies() error {
	own := []string{c.VisitorCookie.Name, c.Challenge.Cookie}
	check := func(at, name string) error {
		for _, o := range own {
			if name != "" && strings.EqualFold(name, o) {
				return fmt.Errorf("%s: balance.cookie %q is tempeh's own cookie", at, name)
			}
		}
		return nil
	}
	if err := check("upstream_balance", c.UpstreamBalance.Cookie); err != nil {
		return err
	}
	for name, b := range c.Backends {
		if err := check("backends: "+name, b.Balance.Cookie); err != nil {
			return err
		}
	}
	for host, list := range c.Routes {
		for i, r := range list {
			if err := check(fmt.Sprintf("routes: %s: route %d", host, i+1), r.Balance.Cookie); err != nil {
				return err
			}
		}
	}
	return nil
}

// Key says what a guarded upstream may reach: two of the same key reach
// the same, so one built for an older upstream_allow is not kept.
func (a Allow) Key() string { return fmt.Sprint(a.Nets, a.Ports) }

// BackendNameOK reports whether name may name a backend (or a route).
func BackendNameOK(name string) bool { return backendName.MatchString(name) }
