package edge

import (
	"crypto/sha256"
	"encoding/hex"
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
// one added for the same host.
func (s *Server) routes() *routeTable {
	hot, gen := s.limits.Load(), s.Routes.Gen()
	if rt := s.routing.Load(); rt != nil && rt.limits == hot && rt.gen == gen {
		return rt
	}
	s.routingMu.Lock()
	defer s.routingMu.Unlock()
	if rt := s.routing.Load(); rt != nil && rt.limits == hot && rt.gen == gen {
		return rt
	}
	rt := &routeTable{limits: hot, gen: gen, m: map[string][]*route{}, backends: map[string]*upstream{}, added: map[string]bool{}}
	backend := func(name string) *upstream {
		if u, ok := rt.backends[name]; ok {
			return u
		}
		b, ok := hot.backends[name]
		if !ok {
			return nil
		}
		u, err := s.newUpstream(b.Upstream, b.Health, b.Host, b.SNIFromHost, b.TLSVerify, false, b.Timeout)
		if err != nil {
			s.log.Error("backend not used", "backend", name, "err", err)
			u = nil
		} else {
			u.setBalance(b.Balance, "tempeh_srv_"+name)
		}
		rt.backends[name] = u
		return u
	}
	for host, list := range hot.routes {
		var out []*route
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
				u, err := s.newUpstream(r.Upstream, r.Health, r.Host, r.SNIFromHost, r.TLSVerify, false, r.Timeout)
				if err != nil {
					s.log.Error("route not used", "host", host, "err", err)
				} else {
					u.setBalance(r.Balance, routeCookie(host, i))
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
		u, err := s.newUpstream(config.Upstreams{{URL: e.Upstream, Weight: 1}}, config.Health{}, e.SendHost, e.SNIFromHost, verify, true, config.Timeouts{})
		if err != nil {
			s.log.Error("route not used", "host", host, "err", err)
			continue
		}
		rt.m[host], rt.added[host] = []*route{{up: u}}, true
	}
	s.routing.Store(rt)
	return rt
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
	var c routeChoice
	raw, norm := req.Path, engine.NormalizePath(req.Path)
	var act map[string]any
	for _, r := range list {
		if r.path != "" {
			sent, normal := underPath(raw, r.path), underPath(norm, r.path)
			if sent != normal {
				return routeChoice{ambiguous: r.path}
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
			if err != nil && !background {
				s.Counters.RouteErrors.Add(1)
				if len(c.errs) < 5 {
					c.errs = append(c.errs, "route "+routeLabel(r)+": "+err.Error())
				}
			}
			if !match {
				continue
			}
		}
		c.up, c.route = r.up, r
		return c
	}
	return c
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
// stick to.
func routeCookie(host string, i int) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d", host, i))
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
