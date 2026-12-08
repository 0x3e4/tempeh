package edge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/stats"
)

// routeTable is the routes in effect, built for the configuration and the
// generation of the routes added at runtime it was built from.
type routeTable struct {
	limits *hotLimits
	gen    uint64
	m      map[string][]*route // a host's routes, in order
	// backends are those of backends the routes name, one upstream each
	// for every route that names it.
	backends map[string]*upstream
	added    map[string]bool // hosts whose route was added at runtime
	// byKey are its upstreams by what they are made of (upstreamKey), for
	// the next table to keep those whose settings did not change.
	byKey map[string]*upstream
}

// route is one route of a host: what it picks, and where it sends it.
type route struct {
	name    string // req.backend
	backend string // the entry of backends it names; "" for its own upstream
	path    string
	methods []string
	when    *policy.Condition
	up      *upstream
	// strip is the path taken off what goes upstream and put back on what
	// comes back (strip_prefix); "" for none.
	strip string
	// response, read and idle are its timeouts over its upstream's (0: the
	// upstream's).
	response, read, idle time.Duration
}

// routes returns the routes in effect, building them again when a reload
// or a change at runtime made them old. A route in tempeh.yaml wins over
// one added for the same host. An upstream whose settings did not change
// is kept from the table before, with what it knows: which addresses are
// down or warming up, the requests in flight, its connections. A reload
// that changes one route, or only rules, so resets nothing else.
func (s *Server) routes() *routeTable {
	hot, gen := s.limits.Load(), s.Routes.Gen()
	if rt := s.routing.Load(); rt != nil && rt.limits == hot && rt.gen == gen {
		return rt
	}
	s.routingMu.Lock()
	defer s.routingMu.Unlock()
	prev := s.routing.Load()
	if prev != nil && prev.limits == hot && prev.gen == gen {
		return prev
	}
	rt := &routeTable{limits: hot, gen: gen, m: map[string][]*route{}, backends: map[string]*upstream{}, added: map[string]bool{},
		byKey: map[string]*upstream{}}
	// upstreamFor is the upstream of these settings: the table before's if
	// it had one, else a new one.
	upstreamFor := func(key string, build func() (*upstream, error)) (*upstream, error) {
		if u, ok := rt.byKey[key]; ok {
			return u, nil // another route of the same settings built it already
		}
		if prev != nil {
			if u, ok := prev.byKey[key]; ok {
				rt.byKey[key] = u
				return u, nil
			}
		}
		u, err := build()
		if err == nil {
			rt.byKey[key] = u
		}
		return u, err
	}
	// guard is what a guarded upstream may reach (upstream_allow), in its
	// key: a changed list builds it again, so no connection kept from
	// before goes where the list no longer lets it.
	guard := func(guarded bool) string {
		if !guarded {
			return ""
		}
		return "guarded " + hot.upstreamAllow.Key()
	}
	backend := func(name string) *upstream {
		if u, ok := rt.backends[name]; ok {
			return u
		}
		b, ok := hot.backends[name]
		if !ok {
			return nil
		}
		cookie := "tempeh_srv_" + name
		pq := b.PostQuantum == config.PostQuantumRequire
		key := upstreamKey("backend "+name, b.Upstream, b.Health, b.Host, b.SNIFromHost, b.TLSVerify, pq, guard(b.Guarded), b.Timeout, b.Balance, cookie)
		u, err := upstreamFor(key, func() (*upstream, error) {
			u, err := s.newUpstream(b.Upstream, b.Health, b.Host, b.SNIFromHost, b.TLSVerify, pq, b.Guarded, b.Timeout)
			if err == nil {
				u.setBalance(b.Balance, cookie)
			}
			return u, err
		})
		if err != nil {
			s.log.Error("backend not used", "backend", name, "err", err)
			u = nil
		}
		rt.backends[name] = u
		return u
	}
	for host, list := range hot.routes {
		var out []*route
		named := map[string]int{}
		for _, r := range list {
			named[r.Name]++
		}
		for i, r := range list {
			rr := &route{name: r.Name, backend: r.Backend, path: r.Path, methods: r.Methods}
			if r.StripPrefix {
				rr.strip = r.Path
			}
			rr.response, rr.read, rr.idle = r.Timeout.Response, r.Timeout.Read, r.Timeout.Idle
			if r.When != "" {
				c, err := policy.CompileCondition(r.When)
				if err != nil { // config.Load checked it
					s.log.Error("route not used", "host", host, "err", err)
					continue
				}
				rr.when = c
			}
			if r.Backend != "" {
				rr.up = backend(r.Backend)
			} else {
				// A route with a name of its own in the list keeps its sticky
				// cookie when routes before it come or go; one without, by
				// its place.
				cookie := routeCookie(host, fmt.Sprint(i))
				if r.Name != "" && named[r.Name] == 1 {
					cookie = routeCookie(host, "name "+r.Name)
				}
				// Two routes of a host with the same settings share one
				// upstream: the same addresses, checked once.
				pq := r.PostQuantum == config.PostQuantumRequire
				key := upstreamKey("route "+host, r.Upstream, r.Health, r.Host, r.SNIFromHost, r.TLSVerify, pq, guard(r.Guarded), r.Timeout, r.Balance, cookie)
				u, err := upstreamFor(key, func() (*upstream, error) {
					u, err := s.newUpstream(r.Upstream, r.Health, r.Host, r.SNIFromHost, r.TLSVerify, pq, r.Guarded, r.Timeout)
					if err == nil {
						u.setBalance(r.Balance, cookie)
					}
					return u, err
				})
				if err != nil {
					s.log.Error("route not used", "host", host, "err", err)
				}
				rr.up = u
			}
			if rr.up == nil {
				continue
			}
			out = append(out, rr)
		}
		rt.m[host] = out // even empty: the host's requests match no route
	}
	for host, e := range s.Routes.Snapshot() {
		if _, fixed := rt.m[host]; fixed {
			continue
		}
		verify := e.TLSVerify
		if verify == "" {
			verify = hot.tlsVerify
		}
		addrs := config.Upstreams{{URL: e.Upstream, Weight: 1}}
		// upstream_post_quantum as it is now: such a route has none of its own.
		pq := hot.upstreamPQ == config.PostQuantumRequire
		key := upstreamKey("added "+host, addrs, config.Health{}, e.SendHost, e.SNIFromHost, verify, pq, guard(true), config.Timeouts{}, config.Balance{}, "")
		u, err := upstreamFor(key, func() (*upstream, error) {
			return s.newUpstream(addrs, config.Health{}, e.SendHost, e.SNIFromHost, verify, pq, true, config.Timeouts{})
		})
		if err != nil {
			s.log.Error("route not used", "host", host, "err", err)
			continue
		}
		rt.m[host], rt.added[host] = []*route{{up: u}}, true
	}
	s.routing.Store(rt)
	if prev != nil {
		for key, u := range prev.byKey {
			if _, kept := rt.byKey[key]; !kept {
				u.closeIdle() // requests on their way finish; nothing new comes
			}
		}
	}
	return rt
}

// upstreamKey says what an upstream is made of: two with the same key are
// the same upstream. owner keeps apart the upstreams of different backends
// and hosts.
func upstreamKey(owner string, addrs config.Upstreams, health config.Health, host string, sni bool, verify string, pq bool, guarded string,
	timeout config.Timeouts, balance config.Balance, cookie string) string {
	if balance.Sticky != "cookie" {
		cookie = "" // unused: a route's place in its list changes nothing
	} else if balance.Cookie != "" {
		cookie = balance.Cookie
	}
	b, _ := json.Marshal(struct {
		Owner   string
		Addrs   config.Upstreams
		Health  config.Health
		Host    string
		SNI     bool
		Verify  string
		PQ      bool
		Guarded string
		Timeout config.Timeouts
		Balance config.Balance
		Cookie  string
	}{owner, addrs, health, host, sni, verify, pq, guarded, timeout, balance, cookie})
	return string(b)
}

// routesOf are the routes a host (normalized, as stats.Host makes it)
// takes: its own, else those of the closest *.domain; ok is false when no
// key of routes covers it, and its requests go to the main upstream.
func (rt *routeTable) routesOf(host string) (list []*route, ok bool) {
	if len(rt.m) == 0 || host == "" {
		return nil, false
	}
	if list, ok := rt.m[host]; ok {
		return list, true
	}
	for d := strings.TrimPrefix(host, "*."); ; {
		_, rest, found := strings.Cut(d, ".")
		if !found {
			return nil, false
		}
		if list, ok := rt.m["*."+rest]; ok {
			return list, true
		}
		d = rest
	}
}

// ReasonNoRoute is the reason of a request no route of its host took: it
// is answered 404 and goes nowhere.
const ReasonNoRoute = "no route of the host takes this request"

// routeChoice is where a request goes.
type routeChoice struct {
	up    *upstream // nil: no route takes it (404), or its path is ambiguous
	route *route    // the route that took it; nil for the main upstream
	// ambiguous is the path of a route the request's path is under as
	// sent but not normalized, or the other way round.
	ambiguous string
	errs      []string // conditions that failed to evaluate
	// tooLarge names the route whose condition the request went past the
	// cost limit of: refused, not tried on the routes after it.
	tooLarge string
}

// backendName is what req.backend says for the request.
func (c routeChoice) backendName() string {
	if c.route == nil {
		return ""
	}
	return c.route.name
}

// chooseRoute picks where req goes: the first route of its host whose
// path, methods and when all hold, or the main upstream for a host no
// key of routes covers. A route's path must hold, or not, for the path
// both as sent and normalized: tempeh decides on the one, the upstream
// reads the other. background: tempeh's own request (robots.txt, an API
// document), whose conditions failing are no one's errors.
func (s *Server) chooseRoute(req *engine.Request, background bool) routeChoice {
	list, ok := s.routes().routesOf(stats.Host(req.Host))
	if !ok {
		return routeChoice{up: s.upstream}
	}
	i, ambiguous, errs, tooLarge := pickRoute(list, req)
	if !background && len(errs) > 0 {
		s.Counters.RouteErrors.Add(uint64(len(errs)))
	}
	c := routeChoice{ambiguous: ambiguous, errs: errs, tooLarge: tooLarge}
	if len(c.errs) > 5 {
		c.errs = c.errs[:5]
	}
	if i >= 0 {
		c.up, c.route = list[i].up, list[i]
	}
	return c
}

// pickRoute is the route of list that takes req: the first whose path,
// methods and condition hold, -1 for none. ambiguous names the path of a
// route the request is under as sent and not as normalized (or the other
// way round): such a request is refused, not guessed. errs are the
// conditions that failed to evaluate, which count as not holding; but a
// request past a condition's cost limit is refused too (tooLarge names
// the route): padding must not push it onto a later route.
func pickRoute(list []*route, req *engine.Request) (i int, ambiguous string, errs []string, tooLarge string) {
	raw, norm := req.Path, engine.NormalizePath(req.Path)
	var act map[string]any
	for i, r := range list {
		if r.path != "" {
			sent, normal := underPath(raw, r.path), underPath(norm, r.path)
			if sent != normal {
				return -1, r.path, errs, ""
			}
			if !sent {
				continue
			}
		}
		if len(r.methods) > 0 && !slices.Contains(r.methods, req.Method) {
			continue
		}
		if r.when != nil {
			if act == nil {
				act = req.RouteActivation()
			}
			match, err := r.when.Match(act)
			if err != nil {
				errs = append(errs, "route "+routeLabel(r)+": "+err.Error())
				if errors.Is(err, engine.ErrCostLimit) {
					return -1, "", errs, routeLabel(r)
				}
			}
			if !match {
				continue
			}
		}
		return i, "", errs, ""
	}
	return -1, "", errs, ""
}

// RouteTrier tries requests on a host's routes as config has them (those
// in effect, or a draft), as the edge would pick: the dashboard's route
// tester and its preview of which requests a change moves.
type RouteTrier struct {
	list  []*route
	dests []string // where each route sends a request: its backend, or its addresses
}

// RouteTrial is which route a request takes: Index, from 0, or -1 for
// none (404); Ambiguous for a path the request is under only as sent or
// only as normalized (refused).
type RouteTrial struct {
	Index     int      `json:"index"`
	Name      string   `json:"name,omitempty"`
	Ambiguous string   `json:"ambiguous,omitempty"`
	Errors    []string `json:"errors,omitempty"`
	// TooLarge names the route whose condition the request went past the
	// cost limit of: refused.
	TooLarge string `json:"too_large,omitempty"`
	// Dest is where the route sends it (its backend, or its addresses), ""
	// for none: a request that keeps its destination has not moved.
	Dest string `json:"-"`
}

// NewRouteTrier compiles a host's routes for trying requests on them.
func NewRouteTrier(list config.RouteList) (*RouteTrier, error) {
	t := &RouteTrier{}
	for i, r := range list {
		rr := &route{name: r.Name, backend: r.Backend, path: r.Path, methods: r.Methods}
		if r.When != "" {
			c, err := policy.CompileCondition(r.When)
			if err != nil {
				return nil, fmt.Errorf("route %d: when: %w", i+1, err)
			}
			rr.when = c
		}
		t.list = append(t.list, rr)
		dest := "backend " + r.Backend
		if r.Backend == "" {
			urls := make([]string, len(r.Upstream))
			for j, a := range r.Upstream {
				urls[j] = a.URL
			}
			dest = "upstream " + strings.Join(urls, ",")
		}
		t.dests = append(t.dests, dest)
	}
	return t, nil
}

// Try says which route takes req.
func (t *RouteTrier) Try(req *engine.Request) RouteTrial {
	i, ambiguous, errs, tooLarge := pickRoute(t.list, req)
	tr := RouteTrial{Index: i, Ambiguous: ambiguous, Errors: errs, TooLarge: tooLarge}
	if i >= 0 {
		tr.Name = t.list[i].name
		tr.Dest = t.dests[i]
	}
	return tr
}

// underPath says p is prefix or below it: /api holds /api and /api/x,
// not /apiary.
func underPath(p, prefix string) bool {
	return prefix == "/" || p == prefix || strings.HasPrefix(p, prefix+"/")
}

// routeLabel names a route for a trace or a log line.
func routeLabel(r *route) string {
	if r.name != "" {
		return r.name
	}
	var parts []string
	if r.path != "" {
		parts = append(parts, r.path)
	}
	if len(r.methods) > 0 {
		parts = append(parts, strings.Join(r.methods, ","))
	}
	if r.when != nil {
		parts = append(parts, "when")
	}
	if len(parts) == 0 {
		return "(default)"
	}
	return strings.Join(parts, " ")
}

// upstreamAt is where tempeh's own GET for path on host goes (robots.txt,
// an API's document): the route a visitor's request for it would take,
// nil when none would.
func (s *Server) upstreamAt(host, path string) *upstream {
	return s.routeAt(host, path).up
}

// routeAt is the route a visitor's GET for path on host takes.
func (s *Server) routeAt(host, path string) routeChoice {
	req := &engine.Request{Method: "GET", Host: host, Path: path, Scheme: "https", Headers: map[string]string{}}
	return s.chooseRoute(req, true)
}

// sameRoute reports whether a visitor's GETs of a and b on host reach the
// same place: the same upstream (a backend's routes share one), with the
// same prefix taken off.
func (s *Server) sameRoute(host, a, b string) bool {
	ca, cb := s.routeAt(host, a), s.routeAt(host, b)
	strip := func(c routeChoice) string {
		if c.route == nil {
			return ""
		}
		return c.route.strip
	}
	return ca.up != nil && ca.up == cb.up && strip(ca) == strip(cb)
}

// mountOf is the prefix a route takes off the path on host before its
// upstream sees it (strip_prefix), "" for none: an API's document fetched
// there names its paths without it.
func (s *Server) mountOf(host, path string) string {
	if c := s.routeAt(host, path); c.route != nil {
		return c.route.strip
	}
	return ""
}

// Destination says where requests for host (a name or *.domain) go: the
// main upstream, or the routes of the host, without credentials.
func (s *Server) Destination(host string) (upstream string, routed bool) {
	list, ok := s.routes().routesOf(host)
	if !ok {
		return s.upstream.addresses(), false
	}
	if len(list) == 1 && list[0].path == "" && len(list[0].methods) == 0 && list[0].when == nil {
		return list[0].up.addresses(), true
	}
	parts := make([]string, 0, len(list))
	for _, r := range list {
		parts = append(parts, routeLabel(r)+" → "+r.up.addresses())
	}
	return strings.Join(parts, "; "), true
}

// routedUpstreams are the upstreams of the routes: each backend once, and
// each route's own.
func (rt *routeTable) routedUpstreams() []*upstream {
	var out []*upstream
	for _, name := range slices.Sorted(maps.Keys(rt.backends)) {
		if u := rt.backends[name]; u != nil {
			out = append(out, u)
		}
	}
	for _, host := range slices.Sorted(maps.Keys(rt.m)) {
		for _, r := range rt.m[host] {
			if r.backend == "" {
				out = append(out, r.up)
			}
		}
	}
	return out
}

// routeCookie is the default name of the sticky cookie of a route's own
// upstream: one per route, so two routes of a host keep apart whom they
// stick to. which is the route's place in the list ("3", the name it had
// before names counted) or "name " and its name.
func routeCookie(host, which string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s", host, which))
	return "tempeh_srv_" + hex.EncodeToString(sum[:4])
}

// heldState is what an upstream address is held in: state.ServerDrain,
// state.ServerMaintenance, or "".
func (s *Server) heldState(addr string) string {
	if e, ok := s.Servers.State(addr); ok {
		return e.State
	}
	return ""
}

// labeledUpstream is an upstream and what it is: the main upstream, a
// backend, or a route's own.
type labeledUpstream struct {
	label string
	u     *upstream
}

// labeledUpstreams are every upstream in effect, named for a person.
func (s *Server) labeledUpstreams() []labeledUpstream {
	out := []labeledUpstream{{"the main upstream", s.upstream}}
	rt := s.routes()
	for _, name := range slices.Sorted(maps.Keys(rt.backends)) {
		if u := rt.backends[name]; u != nil {
			out = append(out, labeledUpstream{"backend " + name, u})
		}
	}
	for _, host := range slices.Sorted(maps.Keys(rt.m)) {
		for i, r := range rt.m[host] {
			if r.backend == "" {
				out = append(out, labeledUpstream{fmt.Sprintf("route %d of %s", i+1, host), r.up})
			}
		}
	}
	return out
}

// ServerKnown says addr (state.ServerAddress) is an address of an upstream
// in effect.
func (s *Server) ServerKnown(addr string) bool {
	for _, l := range s.labeledUpstreams() {
		for _, t := range l.u.targets {
			if t.addr == addr {
				return true
			}
		}
	}
	return false
}

// WouldEmpty names the upstreams that holding addr would leave without an
// address that takes new requests: it is the last of theirs that is no
// backup and neither drained nor in maintenance.
func (s *Server) WouldEmpty(addr string) []string {
	var out []string
	for _, l := range s.labeledUpstreams() {
		has, others := false, 0
		for _, t := range l.u.targets {
			switch {
			case t.addr == addr:
				has = true
			case !t.backup && s.heldState(t.addr) == "":
				others++
			}
		}
		if has && others == 0 {
			out = append(out, l.label)
		}
	}
	return out
}

// KeyFor is the key of routes that takes host, of those has knows: its
// own, else the closest *.domain (which does not cover the domain itself).
func KeyFor(host string, has func(key string) bool) (string, bool) {
	if host == "" {
		return "", false
	}
	if has(host) {
		return host, true
	}
	for d := strings.TrimPrefix(host, "*."); ; {
		_, rest, found := strings.Cut(d, ".")
		if !found {
			return "", false
		}
		if has("*." + rest) {
			return "*." + rest, true
		}
		d = rest
	}
}

// RouteListFor is the routes a host (normalized, as stats.Host makes it)
// takes now, as the edge picks them: those of tempeh.yaml under its own
// key or the closest *.domain, or a route added here; key is the key they
// are under, ok false for a host that goes to the main upstream.
func (s *Server) RouteListFor(host string) (list config.RouteList, key string, ok bool) {
	hot := s.limits.Load()
	added := s.Routes.Snapshot()
	get := func(k string) (config.RouteList, bool) {
		if l, ok := hot.routes[k]; ok {
			return l, true
		}
		if e, ok := added[k]; ok {
			return config.RouteList{{Upstream: config.Upstreams{{URL: e.Upstream, Weight: 1}}}}, true
		}
		return nil, false
	}
	key, ok = KeyFor(host, func(k string) bool { _, ok := get(k); return ok })
	if !ok {
		return nil, "", false
	}
	list, _ = get(key)
	return list, key, true
}
