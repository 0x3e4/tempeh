package learn

import (
	"hash/fnv"
	"sort"
	"strconv"
	"time"
)

// An anomaly is a series' metric far from what is normal for the hour,
// for minutes on end: a rise (a flood, a scan, a wave of errors, many
// clients or values never seen) or, for a whole host's requests, a drop
// (the site stopped getting its visitors).
//
// Each minute the last window minutes are held against the hour's normal.
// A rise must be at least twice the normal, more than 4 standard
// deviations above it (never less than a tenth of the normal: a quiet,
// steady series would otherwise flag a ripple) and at least a floor of its
// own per minute, so a site of ten requests an hour stays quiet. It opens
// after openAfter minutes in a row and ends after quietToEnd minutes
// without.

const (
	window     = 5 // minutes held against the normal
	openAfter  = 3 // minutes in a row before an anomaly opens
	quietToEnd = 5 // minutes without before it ends
	keepEnded  = 200
	keepFor    = 7 * 24 * time.Hour
)

// Rise and Drop are the kinds of anomaly.
const (
	Rise = "rise"
	Drop = "drop"
)

// floor is the least per minute a rise of a metric must reach.
func floor(m int) float64 {
	switch Metrics[m] {
	case Requests:
		return 30
	case Clients, NovelCountry, NovelNetwork, NovelJA4, NovelUAFamily:
		return 20
	}
	return 10
}

// Anomaly is a series' metric far from its normal for a while.
type Anomaly struct {
	ID     string    `json:"id"`
	Host   string    `json:"host"`            // "" every host
	Route  string    `json:"route,omitempty"` // "" the whole host
	Metric string    `json:"metric"`
	Kind   string    `json:"kind"` // Rise or Drop
	Start  time.Time `json:"start"`
	Last   time.Time `json:"last"`         // the last minute it held
	End    time.Time `json:"end,omitzero"` // zero while it holds
	// Value is the metric per minute over the last window it held, Peak
	// the highest of those, Requests the series' requests per minute then
	// (what a novel metric is a share of).
	Value    float64 `json:"value"`
	Peak     float64 `json:"peak"`
	Requests float64 `json:"requests"`
	Normal   float64 `json:"normal"` // per minute, at the hour it opened
	SD       float64 `json:"sd"`
	Days     int     `json:"days"` // days the normal was learned from
	// Covered is a whole host's anomaly that one of its routes' accounts for:
	// the same metric, at least half of it. Neither shown nor alerted on its
	// own, it stays covered to its end.
	Covered bool `json:"covered,omitempty"`
}

// watch is what is known of one series' metric between minutes.
type watch struct {
	host, route string
	over, quiet int
	open        *Anomaly
}

// Change is an anomaly that opened or ended, for alerts.
type Change struct {
	Anomaly Anomaly
	Opened  bool

	key string // its watch
}

// Tick learns the hours that closed and holds the minutes that closed
// against the normal. Call it every minute; it returns what opened and
// ended. It judges the minute before last: the other workers' last
// decisions of a minute come a moment after it (cluster.sync), and every
// worker should judge the same.
//
// The first Tick after a start judges every minute the replay brought
// back, quietly: an anomaly still going comes back as it was, with its
// start and id, and only what changes from now on is said. A minute a tick
// skipped is judged with the next.
func (l *Learner) Tick() []Change {
	now := l.now().Unix()/60 - 1
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollup(now + 1)
	l.seal(now - 1)
	if now <= l.evaluated {
		return nil
	}
	backlog := l.evaluated == 0
	from := l.evaluated + 1
	if backlog {
		from = now
		if l.covered > 0 {
			from = min(now, l.covered+1)
		}
	}
	from = max(from, now-Minutes+window+1) // the minutes kept
	var out []Change
	for t := from; t <= now; t++ {
		l.evaluated = t
		changes := l.judge(t)
		if !backlog || t == now {
			out = append(out, changes...)
		}
	}
	l.indexOpen()
	l.prune(l.now())
	return out
}

// signalView is what Signal reads, made at each Tick and never changed
// after: the request path reads it without the learner's lock.
type signalView struct {
	open  map[string][]string // the metrics of rises open, by host and by host and route
	hosts map[string]*knownView
}

// knownView is a host's known values, and whether its normal of the hour
// has the week that makes anomaly.new speak.
type knownView struct {
	ready bool
	dims  [len(Dims)]map[string]struct{}
}

// signalMetrics are the metrics a rule may read. Blocked is left out: a
// rule that acts on an anomaly blocks, and would keep its own anomaly open.
// The statuses count only what tempeh let through (Sample.Stopped).
func signalMetric(metric string) bool { return metric != Blocked }

// indexOpen publishes the view Signal reads: the rises open (a drop is not
// a flood, and must not read as one), and each host's known values.
func (l *Learner) indexOpen() {
	v := &signalView{open: map[string][]string{}, hosts: map[string]*knownView{}}
	for _, w := range l.watches {
		a := w.open
		if a == nil || a.Kind != Rise || !signalMetric(a.Metric) {
			continue
		}
		v.open[a.Host] = appendOnce(v.open[a.Host], a.Metric)
		if a.Route != "" {
			k := seriesKey(a.Host, a.Route)
			v.open[k] = appendOnce(v.open[k], a.Metric)
		}
	}
	for k := range v.open {
		sort.Strings(v.open[k])
	}
	hour := l.now().UTC().Hour()
	for name, hs := range l.hosts {
		if name == "" {
			continue
		}
		kv := &knownView{}
		if p := l.profiles[seriesKey(name, "")]; p != nil {
			kv.ready = p[0][hour].N >= readyDays
		}
		for d := range Dims {
			kv.dims[d] = make(map[string]struct{}, len(hs.dims[d].m))
			for val, s := range hs.dims[d].m {
				if s.Hours >= knownHours {
					kv.dims[d][val] = struct{}{}
				}
			}
		}
		v.hosts[name] = kv
	}
	l.view.Store(v)
}

func appendOnce(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// Signal is what the learned traffic says of a request to host and route
// with values (country, network "AS…", JA4, User-Agent family): whether
// its host and its route have a rise open, of which metrics, and which of
// its values the host's good traffic never brought. novel stays empty
// until the host has learned a week of the hour: before, everything is.
// A request without a host, or to a host past MaxHosts, reads nothing. It
// takes no lock: it reads what the last Tick published.
func (l *Learner) Signal(host, route string, values [len(Dims)]string) (hostOpen, routeOpen bool, metrics, novel []string) {
	v := l.view.Load()
	if v == nil || host == "" {
		return false, false, nil, nil
	}
	hm, hostOpen := v.open[host]
	rm, routeOpen := v.open[seriesKey(host, route)]
	if hostOpen || routeOpen {
		metrics = append([]string(nil), hm...)
		for _, m := range rm {
			metrics = appendOnce(metrics, m)
		}
		sort.Strings(metrics)
	}
	kv := v.hosts[host]
	if kv == nil || !kv.ready {
		return hostOpen, routeOpen, metrics, nil
	}
	for d, val := range values {
		if _, ok := kv.dims[d][val]; val != "" && !ok {
			novel = append(novel, Dims[d])
		}
	}
	return hostOpen, routeOpen, metrics, novel
}

// judge holds every series' window up to minute t-1 against its normal.
func (l *Learner) judge(t int64) []Change {
	var out []Change
	// A series forgotten (Forget) is judged no more: what it had open ends.
	for key, w := range l.watches {
		if w.route == "" {
			continue
		}
		if hs := l.hosts[w.host]; hs != nil && hs.series[w.route] {
			continue
		}
		if w.open != nil {
			out = append(out, l.end(key, w))
		}
		delete(l.watches, key)
	}
	for _, name := range sortedKeys(l.hosts) {
		hs := l.hosts[name]
		if name == "" && !l.overflow {
			continue // every host is the sum of the hosts already watched
		}
		out = l.evaluate(out, name, "", hs, t)
		for _, r := range sortedKeys(hs.series) {
			out = l.evaluate(out, name, r, hs, t)
		}
	}
	// What a route accounts for is said with the route: a whole host's
	// anomaly covered as it opens stays unsaid to its end; one said before
	// its route's opened is said to its end too.
	l.cover(out)
	kept := out[:0]
	for _, c := range out {
		if w := l.watches[c.key]; c.Opened && w != nil && w.open != nil && w.open.Covered {
			continue
		}
		if !c.Anomaly.Covered {
			kept = append(kept, c)
		}
	}
	return kept
}

// end ends an open anomaly: its end is the minute after its last far one.
func (l *Learner) end(key string, w *watch) Change {
	a := *w.open
	a.End = a.Last.Add(time.Minute)
	for _, e := range l.ended {
		if e.ID == a.ID {
			return Change{Anomaly: a, key: key} // ended before a restart: kept once
		}
	}
	l.ended = append([]Anomaly{a}, l.ended...)
	return Change{Anomaly: a, key: key}
}

// seal closes the minutes up to m: their distinct clients are counted,
// and the sets that counted them go (an attacker with many addresses
// would otherwise keep thousands of them alive for every minute kept).
func (l *Learner) seal(m int64) {
	from := max(l.sealed+1, m-Minutes+1)
	for _, hs := range l.hosts {
		for s := from; s <= m; s++ {
			mn := &hs.minutes[s%Minutes]
			if mn.at != s {
				continue
			}
			mn.all.seal()
			for _, c := range mn.routes {
				c.seal()
			}
		}
	}
	l.sealed = max(l.sealed, m)
}

// evaluate holds a series' last window against its normal.
func (l *Learner) evaluate(out []Change, name, route string, hs *host, now int64) []Change {
	p := l.profiles[seriesKey(name, route)]
	// c is the window, last its last minute: both must be far, so a minute's
	// spike that the window's mean drags along for five minutes stays one.
	var c, last Counts
	for m := now - window; m < now; m++ {
		mn := &hs.minutes[m%Minutes]
		if mn.at != m {
			continue
		}
		var x *Counts
		if route == "" {
			x = &mn.all
		} else if x = mn.routes[route]; x == nil {
			continue
		}
		c.sum(x)
		if m == now-1 {
			last.sum(x)
		}
	}
	at := time.Unix((now-1)*60, 0).UTC()
	hour := at.Hour()
	reqs := float64(c.Requests) / window
	for m := range Metrics {
		if novel(m) && route != "" {
			continue
		}
		for _, kind := range []string{Rise, Drop} {
			if kind == Drop && (m != 0 || route != "") {
				continue
			}
			key := seriesKey(name, route) + "\x00" + Metrics[m] + "\x00" + kind
			w := l.watches[key]
			var s slot
			if p != nil {
				s = p[m][hour]
			}
			v := value(&c, m) / window
			if s.N < readyDays {
				if w != nil && w.open == nil {
					delete(l.watches, key)
				}
				if w == nil || w.open == nil {
					continue
				}
			}
			if w == nil {
				w = &watch{host: name, route: route}
				l.watches[key] = w
			}
			if far(kind, m, v, reqs, &s) && far(kind, m, value(&last, m), float64(last.Requests), &s) {
				w.over++
				w.quiet = 0
			} else {
				w.over = 0
				w.quiet++
			}
			switch {
			case w.open == nil && w.over >= openAfter:
				a := &Anomaly{ID: anomalyID(key, now-int64(openAfter)), Host: name, Route: route, Metric: Metrics[m], Kind: kind,
					Start: time.Unix((now-int64(openAfter))*60, 0).UTC(), Last: at, Value: v, Peak: v, Requests: reqs,
					Normal: s.Mean, SD: s.sd(), Days: int(s.N)}
				w.open = a
				out = append(out, Change{Anomaly: *a, Opened: true, key: key})
			case w.open != nil && w.over > 0:
				w.open.Last, w.open.Value, w.open.Requests = at, v, reqs
				if (kind == Rise && v > w.open.Peak) || (kind == Drop && v < w.open.Peak) {
					w.open.Peak = v
				}
			case w.open != nil && w.quiet >= quietToEnd:
				out = append(out, l.end(key, w))
				delete(l.watches, key)
			case w.open == nil && w.over == 0:
				delete(l.watches, key) // nothing to remember
			}
		}
	}
	return out
}

// far says whether v (per minute) is far enough from the slot's normal.
func far(kind string, m int, v, reqs float64, s *slot) bool {
	if kind == Drop {
		return s.Mean >= floor(m) && v < s.Mean/5
	}
	sd := max(s.sd(), s.Mean/10, 0.5)
	if v < floor(m) || v < 2*s.Mean || v < s.Mean+4*sd {
		return false
	}
	// A novel metric speaks only when most of the requests bring the new
	// values: many new visitors at once, not a few new among many.
	return !novel(m) || v >= reqs/2
}

func anomalyID(key string, start int64) string {
	h := fnv.New64a()
	h.Write([]byte(key))
	return strconv.FormatUint(h.Sum64(), 36) + "-" + strconv.FormatInt(start, 36)
}

// prune keeps the ended anomalies of keepFor, at most keepEnded.
func (l *Learner) prune(now time.Time) {
	cut := now.Add(-keepFor)
	n := 0
	for _, a := range l.ended {
		if n < keepEnded && a.End.After(cut) {
			l.ended[n] = a
			n++
		}
	}
	clear(l.ended[n:])
	l.ended = l.ended[:n]
}

// Anomalies are the open ones, newest first, and the ended of the last
// days, newest first.
func (l *Learner) Anomalies() (open, ended []Anomaly) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, w := range l.watches {
		if w.open != nil {
			open = append(open, *w.open)
		}
	}
	sortAnomalies(open)
	return open, append([]Anomaly(nil), l.ended...)
}

// Anomaly is the one with id, open or ended.
func (l *Learner) Anomaly(id string) (Anomaly, bool) {
	open, ended := l.Anomalies()
	for _, a := range append(open, ended...) {
		if a.ID == id {
			return a, true
		}
	}
	return Anomaly{}, false
}

func sortAnomalies(as []Anomaly) {
	for i := 1; i < len(as); i++ {
		for j := i; j > 0 && (as[j].Start.After(as[j-1].Start) || as[j].Start.Equal(as[j-1].Start) && as[j].ID < as[j-1].ID); j-- {
			as[j], as[j-1] = as[j-1], as[j]
		}
	}
}

// cover marks the anomalies of whole hosts that just opened (in out) and
// that a route of theirs accounts for: the same metric and kind, at least
// half of the host's.
func (l *Learner) cover(out []Change) {
	for _, c := range out {
		w := l.watches[c.key]
		if !c.Opened || w == nil || w.open == nil || w.route != "" {
			continue
		}
		a := w.open
		for _, o := range l.watches {
			r := o.open
			if r != nil && r.Route != "" && r.Host == a.Host && r.Metric == a.Metric && r.Kind == a.Kind && r.Value >= a.Value/2 {
				a.Covered = true
				break
			}
		}
	}
}
