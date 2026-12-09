// Package cost estimates what a request costs the upstream, in units of
// the host's typical request: a fixed cost from the configuration for the
// routes an operator knows are expensive, and otherwise what tempeh
// learned from how long the upstream took to answer.
//
// Costs are relative, so they mean the same on a fast static site and on a
// slow forge, and a host that slows down as a whole doesn't make every
// request expensive.
package cost

import (
	"fmt"
	"math"
	"math/rand/v2"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxCost caps one request's cost, fixed or learned.
const MaxCost = 1000

// learnedMax caps a learned cost: a request that took 50 times as long as
// the host's typical one is expensive enough to say so.
const learnedMax = 50

// Route gives the requests to a path a fixed cost.
type Route struct {
	Host string `yaml:"host"` // optional; "*.example.com" includes the subdomains
	// Path is matched against the normalized path, segment by segment:
	// "*" stands for one segment (or part of one, as in "*.php"), and a
	// final "**" for any number of them.
	Path string `yaml:"path"`
	Cost int    `yaml:"cost"`
}

// Table holds the fixed costs, in order: the first matching route wins.
type Table struct {
	def    int
	routes []compiled
}

type compiled struct {
	host string
	segs []string
	cost int
}

// NewTable checks and compiles the routes. def is the cost of a request
// that no route names and that tempeh knows nothing about yet.
func NewTable(def int, routes []Route) (*Table, error) {
	if def < 1 || def > MaxCost {
		return nil, fmt.Errorf("costs.default must be between 1 and %d", MaxCost)
	}
	t := &Table{def: def}
	for i, r := range routes {
		if !strings.HasPrefix(r.Path, "/") {
			return nil, fmt.Errorf("costs.routes[%d]: path must start with /", i)
		}
		if r.Cost < 1 || r.Cost > MaxCost {
			return nil, fmt.Errorf("costs.routes[%d]: cost must be between 1 and %d", i, MaxCost)
		}
		segs := strings.Split(r.Path[1:], "/")
		for j, s := range segs {
			if s == "**" && j != len(segs)-1 {
				return nil, fmt.Errorf("costs.routes[%d]: ** only at the end of the path", i)
			}
			if _, err := path.Match(s, ""); err != nil {
				return nil, fmt.Errorf("costs.routes[%d]: path: %w", i, err)
			}
		}
		t.routes = append(t.routes, compiled{host: strings.ToLower(strings.TrimSuffix(r.Host, ".")), segs: segs, cost: r.Cost})
	}
	return t, nil
}

// Default is the cost of a request nothing is known about.
func (t *Table) Default() int { return t.def }

// Fixed returns the cost of the first route matching host (normalized, as
// stats.Host makes it) and the normalized path.
func (t *Table) Fixed(host, p string) (int, bool) {
	if len(t.routes) == 0 {
		return 0, false
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for _, r := range t.routes {
		if hostMatch(r.host, host) && pathMatch(r.segs, segs) {
			return r.cost, true
		}
	}
	return 0, false
}

func hostMatch(pattern, host string) bool {
	if pattern == "" {
		return true
	}
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		return host == rest || strings.HasSuffix(host, "."+rest)
	}
	return host == pattern
}

func pathMatch(pattern, segs []string) bool {
	for i, s := range pattern {
		if s == "**" {
			return true
		}
		if i >= len(segs) {
			return false
		}
		if ok, _ := path.Match(s, segs[i]); !ok {
			return false
		}
	}
	return len(segs) == len(pattern)
}

// Template turns a normalized path into the route it belongs to, by
// replacing the segments that name one thing among many (numbers, hashes,
// UUIDs, tokens) with ":id": /alice/shop/blame/74b95be/go.mod becomes
// /alice/shop/blame/:id/go.mod. Long paths keep their first 8 segments.
func Template(p string) string {
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	long := len(segs) > 8
	if long {
		segs = segs[:8]
	}
	for i, s := range segs {
		if isID(s) {
			segs[i] = ":id"
		} else if len(s) > 64 {
			segs[i] = s[:64]
		}
	}
	t := "/" + strings.Join(segs, "/")
	if long {
		t += "/…"
	}
	return t
}

func isID(s string) bool {
	if s == "" {
		return false
	}
	var digits, letters, hex, other int
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digits++
			hex++
		case c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F':
			letters++
			hex++
		case c >= 'g' && c <= 'z' || c >= 'G' && c <= 'Z':
			letters++
		case c == '-' || c == '_':
		default:
			other++
		}
	}
	switch {
	case other > 0:
		return false
	case digits == len(s): // 1042
		return true
	case hex == len(s) && len(s) >= 7 && digits > 0: // a commit
		return true
	case len(s) == 36 && hex == 32 && strings.Count(s, "-") == 4: // a UUID
		return true
	}
	return len(s) >= 16 && digits > 0 && letters > 0 // a token
}

// Learner learns, per host, how long the upstream typically takes to start
// answering, and per route how that compares.
type Learner struct {
	mu        sync.RWMutex
	hosts     map[string]*host
	routes    map[routeKey]*route
	maxHosts  int
	maxRoutes int
	swept     time.Time
	now       func() time.Time
}

type routeKey struct{ host, route string }

// route keeps the running mean of a route's log response times: the
// geometric mean, which one very slow answer doesn't carry away. The first
// samples count equally, later ones with weight 1/50.
type route struct {
	log  float64
	n    int64
	seen time.Time
	size mean // of its answers, in bytes
}

func (r *route) add(x float64) {
	r.n++
	r.log += max(1/float64(r.n), 0.02) * (x - r.log)
}

// mean is a running mean with the same weights.
type mean struct {
	v float64
	n int64
}

func (m *mean) add(x float64) {
	m.n++
	m.v += max(1/float64(m.n), 0.02) * (x - m.v)
}

// host keeps what a typical request of the host takes: the median of the
// per-minute medians of the last hour. Whoever floods the host with
// expensive requests would have to send most of its requests for half an
// hour to make them look typical; a mean of all requests would follow
// them within minutes. Until a minute is complete, the median of the
// current one stands in.
type host struct {
	minute  int64
	cur     []float64 // log response times of this minute (a sample of them)
	offered int       // how many this minute brought
	medians []float64 // of the last 60 minutes with traffic, oldest first
	base    float64   // the typical log response time
	warm    bool      // base can be trusted
	miss    mean      // the size of its 4xx answers, what an unknown path gets
}

const (
	hostWarm   = 50  // answers in the first minute before a host has a typical time
	routeWarm  = 20  // answers of a route before it has an expected cost
	sizeWarm   = 3   // answers before their size says anything
	minuteKeep = 255 // response times kept per minute and host
	hourKeep   = 60  // minute medians kept per host
)

func median(xs []float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	return s[(len(s)-1)/2] // the lower one: a tie doesn't go to the slow side
}

// add records a log response time.
func (h *host) add(x float64, minute int64, rnd uint64) {
	if minute != h.minute {
		if len(h.cur) > 0 {
			h.medians = append(h.medians, median(h.cur))
			if len(h.medians) > hourKeep {
				h.medians = h.medians[1:]
			}
			h.base, h.warm = median(h.medians), true
		}
		h.minute, h.cur, h.offered = minute, h.cur[:0], 0
	}
	h.offered++
	if len(h.cur) < minuteKeep {
		h.cur = append(h.cur, x)
	} else if i := rnd % uint64(h.offered); i < minuteKeep { // reservoir sampling
		h.cur[i] = x
	}
	if len(h.medians) == 0 && len(h.cur) >= hostWarm && h.offered%10 == 0 {
		h.base, h.warm = median(h.cur), true
	}
}

// NewLearner learns up to maxRoutes routes on up to maxHosts hosts.
func NewLearner(maxHosts, maxRoutes int) *Learner {
	return &Learner{hosts: map[string]*host{}, routes: map[routeKey]*route{},
		maxHosts: maxHosts, maxRoutes: maxRoutes, now: time.Now}
}

func logSeconds(d time.Duration) float64 { return math.Log(max(d.Seconds(), 1e-4)) }

func relative(log, base float64) int {
	return min(max(int(math.Round(math.Exp(log-base))), 1), learnedMax)
}

// Observe records how long the upstream took to start answering a request
// to route on host, and returns what the request cost: 1 for a typical
// one, 0 while the host is too new to tell.
func (l *Learner) Observe(hostname, rt string, d time.Duration) int {
	x := logSeconds(d)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	h := l.hosts[hostname]
	if h == nil {
		if len(l.hosts) >= l.maxHosts {
			return 0
		}
		h = &host{minute: now.Unix() / 60}
		l.hosts[hostname] = h
	}
	cost := 0
	if h.warm {
		cost = relative(x, h.base)
	}
	h.add(x, now.Unix()/60, rand.Uint64())

	k := routeKey{hostname, rt}
	r := l.routes[k]
	if r == nil {
		if len(l.routes) >= l.maxRoutes {
			l.sweep(now)
		}
		if len(l.routes) >= l.maxRoutes {
			return cost // full of routes that are in use: this one isn't learned
		}
		r = &route{}
		l.routes[k] = r
	}
	r.add(x)
	r.seen = now
	return cost
}

// Cost is what a request to host that took d cost, as Observe says, but
// learning nothing of it: for a time the visitor had a part in (a slow
// upload), which it pays itself and which teaches nothing of the route.
func (l *Learner) Cost(hostname string, d time.Duration) int {
	x := logSeconds(d)
	l.mu.RLock()
	defer l.mu.RUnlock()
	if h := l.hosts[hostname]; h != nil && h.warm {
		return relative(x, h.base)
	}
	return 0
}

// sweep forgets routes nobody asked for in an hour, at most once a minute.
func (l *Learner) sweep(now time.Time) {
	if now.Sub(l.swept) < time.Minute {
		return
	}
	l.swept = now
	for k, r := range l.routes {
		if now.Sub(r.seen) > time.Hour {
			delete(l.routes, k)
		}
	}
}

// Expected returns the learned cost of a route, once there is enough to
// go by.
func (l *Learner) Expected(hostname, rt string) (int, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	h, r := l.hosts[hostname], l.routes[routeKey{hostname, rt}]
	if h == nil || r == nil || !h.warm || r.n < routeWarm {
		return 0, false
	}
	return relative(r.log, h.base), true
}

// ObserveSize records how many bytes the upstream answered a request to
// route on host with. Hosts and routes are the ones Observe has seen.
func (l *Learner) ObserveSize(hostname, rt string, status int, n int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if h := l.hosts[hostname]; h != nil && status >= 400 {
		h.miss.add(float64(n))
	}
	if r := l.routes[routeKey{hostname, rt}]; r != nil {
		r.size.add(float64(n))
	}
}

// Size estimates the bytes of the upstream's answer to a request: what the
// route usually answers, else what the host answers paths it doesn't know,
// since most of what gets refused are probes for such paths. 0 until there
// is something to go by. The host's mean over all routes would be much too
// high: one page's images say nothing about a scanner's next guess.
func (l *Learner) Size(hostname, rt string) int64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if r := l.routes[routeKey{hostname, rt}]; r != nil && r.size.n >= sizeWarm {
		return int64(r.size.v)
	}
	if h := l.hosts[hostname]; h != nil && h.miss.n >= sizeWarm {
		return int64(h.miss.v)
	}
	return 0
}

// RouteCost is a learned route, for people.
type RouteCost struct {
	Host     string  `json:"host"`
	Route    string  `json:"route"`
	Cost     int     `json:"cost"`
	MS       float64 `json:"ms"`      // typical time to the first byte
	HostMS   float64 `json:"host_ms"` // the same for a typical request of the host
	Requests int64   `json:"requests"`
}

// Top lists the most expensive learned routes, on host or on all hosts.
func (l *Learner) Top(hostname string, n int) []RouteCost {
	type ranked struct {
		RouteCost
		ratio float64
	}
	ms := func(log float64) float64 { return math.Round(math.Exp(log)*1e4) / 10 }
	var all []ranked
	l.mu.RLock()
	for k, r := range l.routes {
		h := l.hosts[k.host]
		if hostname != "" && k.host != hostname || h == nil || !h.warm || r.n < routeWarm {
			continue
		}
		all = append(all, ranked{RouteCost{Host: k.host, Route: k.route, Cost: relative(r.log, h.base),
			MS: ms(r.log), HostMS: ms(h.base), Requests: r.n}, r.log - h.base})
	}
	l.mu.RUnlock()
	sort.Slice(all, func(i, j int) bool {
		if all[i].ratio != all[j].ratio {
			return all[i].ratio > all[j].ratio
		}
		return all[i].Host+all[i].Route < all[j].Host+all[j].Route
	})
	out := make([]RouteCost, 0, min(n, len(all)))
	for _, r := range all[:min(n, len(all))] {
		out = append(out, r.RouteCost)
	}
	return out
}
