// Package learn learns what a site's traffic looks like, so tempeh can say
// when it stops looking like that: per host and per route, what arrives
// each minute, and which countries, networks, TLS fingerprints and
// User-Agent families its visitors come with.
//
// It learns only from good traffic: requests tempeh allowed, that no rule
// (shadow ones included) wanted more for, from clients it did not ban, with
// a low score and an answer below 400. An attacker's requests are counted,
// but what they bring never becomes known, and the routes it sprays never
// get series of their own. A value becomes known only after good requests
// brought it in three different hours, so a burst does not teach anything,
// and it is forgotten after Forget without one.
//
// Everything is bounded: hosts, routes per host, known values per
// dimension, distinct clients per minute.
package learn

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Dimensions whose values tempeh learns, and counts the unknown ones of.
const (
	Country  = "country"
	Network  = "network"
	JA4      = "ja4"
	UAFamily = "ua_family"
)

// Dims are the learned dimensions, in the order Counts.Novel holds them.
var Dims = [...]string{Country, Network, JA4, UAFamily}

// Other is the route of the requests to routes without a series of their
// own: new ones, rare ones and whatever an attacker makes up.
const Other = "*"

// Minutes is how long the counts of each minute are kept: what an anomaly
// is judged on, and what the patterns are read from.
const Minutes = 120

// knownHours is how many different hours a value must have come with good
// requests before it is known.
const knownHours = 3

// maxClients bounds the distinct clients counted in a minute: past it, the
// count says "at least".
const maxClients = 4096

// Config bounds what is learned.
type Config struct {
	MaxHosts  int           // hosts with series of their own; the rest count for every host only
	MaxRoutes int           // routes per host with series of their own
	Known     int           // values kept per dimension and host
	Forget    time.Duration // a value no good request brought for this long is forgotten
	// GoodBelow is the score a good request stays under: half the lowest
	// threshold that acts.
	GoodBelow int
	// GoodBelowFor, when set, is GoodBelow for a host (normalized, "" for
	// one tempeh does not serve): the thresholds that run now, the host's
	// own (thresholds.hosts).
	GoodBelowFor func(host string) int
}

// goodBelow is the score a good request to host stays under.
func (c *Config) goodBelow(host string) int {
	if c.GoodBelowFor != nil {
		if n := c.GoodBelowFor(host); n > 0 {
			return n
		}
	}
	return c.GoodBelow
}

func (c *Config) defaults() {
	if c.MaxHosts <= 0 {
		c.MaxHosts = 50
	}
	if c.MaxRoutes <= 0 {
		c.MaxRoutes = 30
	}
	if c.Known <= 0 {
		c.Known = 512
	}
	if c.Forget <= 0 {
		c.Forget = 14 * 24 * time.Hour
	}
	if c.GoodBelow <= 0 {
		c.GoodBelow = 25
	}
}

// Sample is what tempeh learns from one request.
type Sample struct {
	Time    time.Time
	Host    string // normalized; "" for a host tempeh does not serve
	Route   string // the path's template (cost.Template)
	Status  int
	Allowed bool // allowed, and nothing, shadow rules included, wanted more
	// Stopped is what tempeh answered itself: a block, a challenge, a tarpit,
	// a ban. Its status is tempeh's, not the site's, and is not counted.
	Stopped  bool
	Banned   bool
	Score    int // the higher of the score and the shadow score
	Client   string
	Country  string
	Network  string // "AS24940"
	JA4      string
	UAFamily string
}

// good says whether s may teach: see the package comment.
func (s *Sample) good(c *Config) bool {
	return s.Allowed && !s.Banned && s.Score < c.goodBelow(s.Host) && s.Status > 0 && s.Status < 400
}

func (s *Sample) value(dim int) string {
	switch Dims[dim] {
	case Country:
		return s.Country
	case Network:
		return s.Network
	case JA4:
		return s.JA4
	case UAFamily:
		return s.UAFamily
	}
	return ""
}

// Counts are a minute's requests to a host or a route.
type Counts struct {
	Requests  uint32 `json:"requests"`
	Status4xx uint32 `json:"status_4xx"`
	Status5xx uint32 `json:"status_5xx"`
	Blocked   uint32 `json:"blocked"` // anything but allowed
	Good      uint32 `json:"good"`
	Clients   uint32 `json:"clients"` // distinct, up to maxClients
	// Novel counts the requests with a value tempeh does not know in each
	// of Dims (no value: not counted). Only for a host's series, where the
	// known values are.
	Novel [len(Dims)]uint32 `json:"novel"`

	clients map[string]struct{}
	sealed  bool // the minute closed: no more distinct clients (seal)
}

// seal stops counting distinct clients and lets their set go.
func (c *Counts) seal() {
	c.clients, c.sealed = nil, true
}

func (c *Counts) add(s *Sample, good bool) {
	c.Requests++
	switch {
	case s.Stopped:
		// tempeh's own answer: a rule acting on an anomaly must not raise
		// the errors that keep it open.
	case s.Status >= 500:
		c.Status5xx++
	case s.Status >= 400:
		c.Status4xx++
	}
	if !s.Allowed || s.Banned {
		c.Blocked++
	}
	if good {
		c.Good++
	}
	if s.Client != "" && c.Clients < maxClients && !c.sealed {
		if c.clients == nil {
			c.clients = map[string]struct{}{}
		}
		if _, ok := c.clients[s.Client]; !ok {
			c.clients[s.Client] = struct{}{}
			c.Clients++
		}
	}
}

// minute is one minute of a host: its whole and its routes'.
type minute struct {
	at     int64 // unix minute; 0: empty
	all    Counts
	routes map[string]*Counts
}

// seen is a value that good requests brought.
type seen struct {
	First int64  `json:"first"` // unix hour
	Last  int64  `json:"last"`
	Hours uint32 `json:"hours"` // different hours, up to knownHours and on
}

// values are the values of one dimension a host's good requests brought.
type values struct {
	m map[string]*seen
}

// learn notes v from a good request in hour h, making room in full by
// dropping the value seen longest ago.
func (vs *values) learn(v string, h int64, limit int) {
	if v == "" {
		return
	}
	if vs.m == nil {
		vs.m = map[string]*seen{}
	}
	if s, ok := vs.m[v]; ok {
		if h > s.Last {
			s.Last = h
			s.Hours++
		} else if h < s.First {
			s.First = h
		}
		return
	}
	if len(vs.m) >= limit {
		oldest, at := "", int64(1<<62)
		for k, s := range vs.m {
			// The not yet known go first, then the longest unseen.
			score := s.Last
			if s.Hours >= knownHours {
				score += 1 << 40
			}
			if score < at {
				oldest, at = k, score
			}
		}
		delete(vs.m, oldest)
	}
	vs.m[v] = &seen{First: h, Last: h, Hours: 1}
}

func (vs *values) known(v string) bool {
	s, ok := vs.m[v]
	return ok && s.Hours >= knownHours
}

// forget drops the values last seen before hour h.
func (vs *values) forget(h int64) {
	for k, s := range vs.m {
		if s.Last < h {
			delete(vs.m, k)
		}
	}
}

// host is what tempeh learned of one host, or of every host ("").
type host struct {
	minutes [Minutes]minute
	routes  values // routes good requests used; the known ones up to MaxRoutes have series
	dims    [len(Dims)]values
	series  map[string]bool // routes with a series of their own
}

// Learner learns per host, from every worker's decisions alike, so each
// worker of a cluster learns the same.
type Learner struct {
	mu    sync.Mutex
	cfg   Config
	hosts map[string]*host
	now   func() time.Time

	overflow  bool                       // a host past MaxHosts counted for every host only
	covered   int64                      // the first minute counted: hours from it on are whole
	profiles  map[string]*profile        // the normal of each series (baseline.go)
	rolled    int64                      // the last hour learned
	watches   map[string]*watch          // series held against their normal (anomaly.go)
	evaluated int64                      // the last minute held against it
	sealed    int64                      // the last minute whose client sets went
	ended     []Anomaly                  // newest first
	view      atomic.Pointer[signalView] // what Signal reads, published by Tick
}

// New makes a Learner.
func New(cfg Config) *Learner {
	cfg.defaults()
	return &Learner{cfg: cfg, hosts: map[string]*host{"": {}}, now: time.Now, profiles: map[string]*profile{}, watches: map[string]*watch{}}
}

// Add learns from one request. Requests older than Minutes still teach the
// known values (a restart's replay), but count for no minute.
func (l *Learner) Add(s Sample) {
	if s.Time.IsZero() {
		return
	}
	good := s.good(&l.cfg)
	h, m := s.Time.Unix()/3600, s.Time.Unix()/60
	recent := m > l.now().Unix()/60-Minutes
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, name := range []string{"", s.Host} {
		hs := l.host(name)
		if hs == nil {
			continue
		}
		if good {
			if name != "" {
				hs.routes.learn(s.Route, h, l.cfg.MaxRoutes*4)
				hs.promote(s.Route, l.cfg.MaxRoutes)
			}
			for d := range Dims {
				hs.dims[d].learn(s.value(d), h, l.cfg.Known)
			}
		}
		if !recent {
			continue
		}
		if l.covered == 0 {
			l.covered = m
		}
		mn := &hs.minutes[m%Minutes]
		if mn.at != m {
			*mn = minute{at: m}
		}
		mn.all.add(&s, good)
		for d := range Dims {
			if v := s.value(d); v != "" && !hs.dims[d].known(v) {
				mn.all.Novel[d]++
			}
		}
		if name == "" {
			continue
		}
		route := Other
		if hs.series[s.Route] {
			route = s.Route
		}
		if mn.routes == nil {
			mn.routes = map[string]*Counts{}
		}
		c := mn.routes[route]
		if c == nil {
			c = &Counts{}
			mn.routes[route] = c
		}
		c.add(&s, good)
	}
}

// host is the host named, made if there is room; nil past MaxHosts.
func (l *Learner) host(name string) *host {
	if hs, ok := l.hosts[name]; ok {
		return hs
	}
	if name == "" {
		return nil
	}
	if len(l.hosts) > l.cfg.MaxHosts {
		l.overflow = true
		return nil
	}
	hs := &host{}
	l.hosts[name] = hs
	return hs
}

// promote gives a route that became known a series of its own, while
// there is room.
func (hs *host) promote(route string, limit int) {
	if hs.series[route] || !hs.routes.known(route) || len(hs.series) >= limit {
		return
	}
	if hs.series == nil {
		hs.series = map[string]bool{}
	}
	hs.series[route] = true
}

// Forget drops what no good request brought for Forget, and the routes'
// series with it. Run it now and then (hourly).
func (l *Learner) Forget() {
	before := l.now().Add(-l.cfg.Forget).Unix() / 3600
	l.mu.Lock()
	defer l.mu.Unlock()
	for name, hs := range l.hosts {
		hs.routes.forget(before)
		for d := range hs.dims {
			hs.dims[d].forget(before)
		}
		for r := range hs.series {
			if !hs.routes.known(r) {
				delete(hs.series, r)
				delete(l.profiles, seriesKey(name, r)) // its place for a route that has traffic
			}
		}
	}
}

// Minute is a host's counts in one minute, whole and per route.
type Minute struct {
	At     time.Time         `json:"at"`
	All    Counts            `json:"all"`
	Routes map[string]Counts `json:"routes,omitempty"`
}

// Recent is a host's ("": every host's) last n minutes that had requests,
// oldest first, up to the minute before now (the current one is not over).
func (l *Learner) Recent(name string, n int) []Minute {
	now := l.now().Unix() / 60
	l.mu.Lock()
	defer l.mu.Unlock()
	hs := l.hosts[name]
	if hs == nil {
		return nil
	}
	var out []Minute
	for m := now - int64(min(n, Minutes-1)); m < now; m++ {
		mn := &hs.minutes[m%Minutes]
		if mn.at != m {
			continue
		}
		x := Minute{At: time.Unix(m*60, 0).UTC(), All: mn.all}
		if len(mn.routes) > 0 {
			x.Routes = make(map[string]Counts, len(mn.routes))
			for r, c := range mn.routes {
				x.Routes[r] = *c
			}
		}
		out = append(out, x)
	}
	return out
}

// Hosts are the hosts with series of their own, sorted.
func (l *Learner) Hosts() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.hosts))
	for h := range l.hosts {
		if h != "" {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// Routes are a host's routes with series of their own, sorted.
func (l *Learner) Routes(name string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	hs := l.hosts[name]
	if hs == nil {
		return nil
	}
	out := make([]string, 0, len(hs.series))
	for r := range hs.series {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// SetClock makes the learner read the time from now, for tests. Call it
// before the first Add.
func (l *Learner) SetClock(now func() time.Time) { l.now = now }

// Settled says whether tempeh has counted requests here long enough that
// a value good requests brought is known by now: an unknown one was not
// brought in knownHours hours. Before, nothing is known yet.
func (l *Learner) Settled() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.covered != 0 && l.now().Unix()/60-l.covered >= knownHours*60
}

// Seen says whether good requests brought value of dim on any host
// lately, known yet or not: kept until forgotten or made room for.
func (l *Learner) Seen(dim, value string) bool {
	d := dimIndex(dim)
	if d < 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.hosts[""].dims[d].m[value]
	return ok
}

// Known says whether value of dim is known for a host ("": every host).
func (l *Learner) Known(name, dim, value string) bool {
	d := dimIndex(dim)
	if d < 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	hs := l.hosts[name]
	return hs != nil && hs.dims[d].known(value)
}

func dimIndex(dim string) int {
	for i, d := range Dims {
		if strings.EqualFold(d, dim) {
			return i
		}
	}
	return -1
}

// Good says whether a request is one tempeh learns from (see the package
// comment): what is not good is what an attack's patterns are read from.
func (l *Learner) Good(s Sample) bool { return s.good(&l.cfg) }

// Suspicious says whether a request is one an attack's patterns are read
// from: tempeh stopped it, a shadow rule wanted to, or its score reached
// what a good request stays under. A request tempeh let through with a low
// score is neither good nor suspicious when its answer was an error: a
// visitor's 404 is no attack.
func (l *Learner) Suspicious(s Sample) bool {
	return !s.Allowed || s.Banned || s.Score >= l.cfg.goodBelow(s.Host)
}

// KnownRoute says whether good requests used a host's route ("" every
// host) in three different hours lately: a route visitors use is no rule
// by itself.
func (l *Learner) KnownRoute(host, route string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	hs := l.hosts[host]
	return hs != nil && hs.routes.known(route)
}
