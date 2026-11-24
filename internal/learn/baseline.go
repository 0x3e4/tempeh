package learn

import (
	"math"
	"sort"
	"time"
)

// What is normal: for each series (a host, a host's route, and every host
// together) and each metric, the per-minute value of each hour of the day,
// as an exponentially weighted mean and variance over the days. Each
// closed hour updates its slot once a day, so the slot remembers about
// alpha's two weeks, and speaks once readyDays of that hour are in.
//
// An hour far above its slot's normal teaches only up to mean + 3 standard
// deviations (winsorized): an attacker who wants tomorrow's normal to hold
// today's flood has to raise it a little every day, for weeks, without
// being noticed.

// Metrics of a series, in the order profiles hold them.
const (
	Requests  = "requests"
	Errors4xx = "status_4xx"
	Errors5xx = "status_5xx"
	Blocked   = "blocked"
	Clients   = "clients"
	// NovelCountry and the others are the requests with a value the host's
	// good traffic never brought: whole hosts only.
	NovelCountry  = "novel_country"
	NovelNetwork  = "novel_network"
	NovelJA4      = "novel_ja4"
	NovelUAFamily = "novel_ua_family"
)

// Metrics are the metrics, in the order profiles hold them.
var Metrics = [...]string{Requests, Errors4xx, Errors5xx, Blocked, Clients, NovelCountry, NovelNetwork, NovelJA4, NovelUAFamily}

const (
	alpha     = 2.0 / 15 // about two weeks of days
	readyDays = 7        // days of an hour before it speaks
)

// slot is one hour of the day of one metric.
type slot struct {
	Mean float64 `json:"m"`
	Var  float64 `json:"v"`
	N    uint32  `json:"n"` // days learned
}

func (s *slot) sd() float64 { return math.Sqrt(max(s.Var, 0)) }

// learn takes one day's value of the hour.
func (s *slot) learn(x float64) {
	if s.N >= 3 {
		x = min(x, s.Mean+3*s.sd()+1) // winsorized: see above
	}
	a := alpha
	if s.N < readyDays {
		a = 1 / float64(s.N+1) // the first days: their plain mean
	}
	d := x - s.Mean
	inc := a * d
	s.Mean += inc
	s.Var = (1 - a) * (s.Var + d*inc)
	s.N++
}

// profile is a series' normal: per metric, per hour of the day.
type profile [len(Metrics)][24]slot

// value is a metric of counts, per minute.
func value(c *Counts, m int) float64 {
	switch Metrics[m] {
	case Requests:
		return float64(c.Requests)
	case Errors4xx:
		return float64(c.Status4xx)
	case Errors5xx:
		return float64(c.Status5xx)
	case Blocked:
		return float64(c.Blocked)
	case Clients:
		return float64(c.Clients)
	case NovelCountry:
		return float64(c.Novel[0])
	case NovelNetwork:
		return float64(c.Novel[1])
	case NovelJA4:
		return float64(c.Novel[2])
	case NovelUAFamily:
		return float64(c.Novel[3])
	}
	return 0
}

// novel says whether metric m is one of the novel ones, which whole hosts
// have only.
func novel(m int) bool { return m >= 5 }

// seriesKey names a series: host, then route ("" for the whole host).
func seriesKey(host, route string) string { return host + "\x00" + route }

// rollup learns the hours that closed since the last one, from the minutes
// kept: an hour learns only if the minutes reach back to its start (no
// hour of a restart is taken for a quiet one).
func (l *Learner) rollup(now int64) {
	cur := now / 60
	if l.rolled == 0 {
		l.rolled = cur - 1
		return
	}
	for h := l.rolled + 1; h < cur; h++ {
		l.rolled = h
		if l.covered == 0 || h*60 < l.covered || h*60 < now-Minutes {
			continue // not all of it was seen
		}
		for name, hs := range l.hosts {
			l.rollHost(name, hs, h)
		}
	}
}

// rollHost learns hour h of a host and its routes.
func (l *Learner) rollHost(name string, hs *host, h int64) {
	var all Counts
	routes := map[string]*Counts{}
	for m := h * 60; m < h*60+60; m++ {
		mn := &hs.minutes[m%Minutes]
		if mn.at != m {
			continue
		}
		all.sum(&mn.all)
		for r, c := range mn.routes {
			if routes[r] == nil {
				routes[r] = &Counts{}
			}
			routes[r].sum(c)
		}
	}
	hour := int((h%24 + 24) % 24)
	l.learnSeries(seriesKey(name, ""), &all, hour, true)
	if name == "" {
		return
	}
	for r := range hs.series {
		c := routes[r]
		if c == nil {
			c = &Counts{}
		}
		l.learnSeries(seriesKey(name, r), c, hour, false)
	}
}

func (l *Learner) learnSeries(key string, c *Counts, hour int, whole bool) {
	p := l.profiles[key]
	if p == nil {
		if len(l.profiles) >= maxProfiles(l.cfg) {
			return
		}
		p = &profile{}
		l.profiles[key] = p
	}
	for m := range Metrics {
		if novel(m) && !whole {
			continue
		}
		p[m][hour].learn(value(c, m) / 60)
	}
}

func maxProfiles(c Config) int { return (c.MaxHosts + 1) * (c.MaxRoutes + 1) }

func (c *Counts) sum(o *Counts) {
	c.Requests += o.Requests
	c.Status4xx += o.Status4xx
	c.Status5xx += o.Status5xx
	c.Blocked += o.Blocked
	c.Good += o.Good
	c.Clients += o.Clients // distinct per minute, summed: what Clients means per minute
	for d := range c.Novel {
		c.Novel[d] += o.Novel[d]
	}
}

// Learning says how far a host ("" every host) got: the days of the
// current hour learned, of readyDays.
type Learning struct {
	Days  int  `json:"days"`
	Ready bool `json:"ready"`
	Of    int  `json:"of"`
}

// Learned is how far a host's normal got for the current hour.
func (l *Learner) Learned(host string) Learning {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.profiles[seriesKey(host, "")]
	out := Learning{Of: readyDays}
	if p != nil {
		out.Days = int(p[0][now.UTC().Hour()].N)
	}
	out.Ready = out.Days >= readyDays
	return out
}

// Normal is a series' normal for a metric at an hour: per minute.
type Normal struct {
	Mean float64 `json:"mean"`
	SD   float64 `json:"sd"`
	Days int     `json:"days"`
}

// NormalOf is the normal of a host's ("" every host) route ("" the whole
// host) for a metric in the hour of t.
func (l *Learner) NormalOf(host, route, metric string, t time.Time) (Normal, bool) {
	m := metricIndex(metric)
	if m < 0 {
		return Normal{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.profiles[seriesKey(host, route)]
	if p == nil {
		return Normal{}, false
	}
	s := p[m][t.UTC().Hour()]
	return Normal{Mean: s.Mean, SD: s.sd(), Days: int(s.N)}, true
}

func metricIndex(metric string) int {
	for i, m := range Metrics {
		if m == metric {
			return i
		}
	}
	return -1
}

// sortedKeys are a map's keys, sorted: for a stable order of evaluation.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MetricOf is a metric of a minute's counts ("requests", "novel_ja4", ...);
// 0 for a metric that is not one.
func MetricOf(c *Counts, metric string) float64 {
	if m := metricIndex(metric); m >= 0 {
		return value(c, m)
	}
	return 0
}
