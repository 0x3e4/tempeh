// Package stats keeps per-minute aggregates of decisions for reporting:
// time series by action and top-N tables (clients, rules, paths, JA4),
// served as JSON for dashboards such as Grafana.
//
// Prometheus counters answer "how many"; these aggregates answer "who" and
// "what", which would be too high-cardinality for Prometheus labels.
package stats

import (
	"sort"
	"sync"
	"time"
)

// Observation is what the edge reports for every request.
type Observation struct {
	Time         time.Time
	Action       string // allow | tarpit | block
	ShadowAction string
	Banned       bool
	Category     string
	Client       string
	Path         string
	JA4          string
	Country      string
	Rules        []string // ids of matched rules (enforced and shadow)
	Status       int
}

// Dimensions of the top-N tables.
const (
	Clients        = "clients"
	BlockedClients = "blocked_clients"
	Rules          = "rules"
	Paths          = "paths"
	BlockedPaths   = "blocked_paths"
	JA4            = "ja4"
	Countries      = "countries"
)

var dims = []string{Clients, BlockedClients, Rules, Paths, BlockedPaths, JA4, Countries}

// topK approximates the most frequent keys with the Space-Saving
// algorithm: a fixed number of counters; a new key replaces the smallest
// one and inherits its count. Frequent keys are never lost, counts of rare
// keys are overestimated, and memory stays bounded however many distinct
// values attackers send.
type topK struct {
	m map[string]uint64
	k int
}

func (t *topK) add(key string) {
	if key == "" {
		return
	}
	if t.m == nil {
		t.m = make(map[string]uint64, t.k)
	}
	if _, ok := t.m[key]; ok || len(t.m) < t.k {
		t.m[key]++
		return
	}
	minKey, minVal := "", ^uint64(0)
	for k, v := range t.m {
		if v < minVal {
			minKey, minVal = k, v
		}
	}
	delete(t.m, minKey)
	t.m[key] = minVal + 1
}

type bucket struct {
	minute     int64
	requests   uint64
	actions    map[string]uint64
	categories map[string]uint64
	statuses   map[string]uint64
	top        map[string]*topK
}

// Aggregator holds one bucket per minute for the retention period.
type Aggregator struct {
	mu      sync.Mutex
	buckets []bucket
	k       int
	now     func() time.Time
}

// New keeps retention worth of minute buckets, each tracking up to k keys
// per top-N dimension.
func New(retention time.Duration, k int) *Aggregator {
	n := max(int(retention/time.Minute), 1)
	return &Aggregator{buckets: make([]bucket, n), k: k, now: time.Now}
}

const maxPathLen = 200

// Add records one observation.
func (a *Aggregator) Add(o Observation) {
	minute := o.Time.Unix() / 60
	path := o.Path
	if len(path) > maxPathLen {
		path = path[:maxPathLen]
	}
	blocked := o.Action == "block"

	a.mu.Lock()
	defer a.mu.Unlock()
	b := &a.buckets[minute%int64(len(a.buckets))]
	if b.minute != minute {
		*b = bucket{minute: minute, actions: map[string]uint64{}, categories: map[string]uint64{},
			statuses: map[string]uint64{}, top: map[string]*topK{}}
		for _, d := range dims {
			b.top[d] = &topK{k: a.k}
		}
	}
	b.requests++
	b.actions[o.Action]++
	if o.Banned {
		b.actions["banned"]++
	}
	if o.ShadowAction == "block" && !blocked {
		b.actions["shadow_block"]++
	}
	b.categories[o.Category]++
	if o.Status > 0 {
		b.statuses[statusClass(o.Status)]++
	}
	b.top[Clients].add(o.Client)
	b.top[Paths].add(path)
	b.top[JA4].add(o.JA4)
	b.top[Countries].add(o.Country)
	if blocked {
		b.top[BlockedClients].add(o.Client)
		b.top[BlockedPaths].add(path)
	}
	for _, r := range o.Rules {
		b.top[Rules].add(r)
	}
}

func statusClass(s int) string {
	switch {
	case s < 200:
		return "1xx"
	case s < 300:
		return "2xx"
	case s < 400:
		return "3xx"
	case s < 500:
		return "4xx"
	}
	return "5xx"
}

// KV is one row of a top-N table.
type KV struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
}

// Point is one step of the time series.
type Point struct {
	Time        time.Time `json:"time"`
	Requests    uint64    `json:"requests"`
	Allow       uint64    `json:"allow"`
	Tarpit      uint64    `json:"tarpit"`
	Block       uint64    `json:"block"`
	ShadowBlock uint64    `json:"shadow_block"`
}

// Report is the JSON served at /v1/stats.
type Report struct {
	From       time.Time         `json:"from"`
	To         time.Time         `json:"to"`
	Step       string            `json:"step"`
	Totals     map[string]uint64 `json:"totals"`
	Categories []KV              `json:"categories"`
	Statuses   []KV              `json:"statuses"`
	Series     []Point           `json:"series"`
	Top        map[string][]KV   `json:"top"`
}

// Query aggregates the last window, with series points every step and n
// rows per top-N table. Top-N counts are approximate (see topK).
func (a *Aggregator) Query(window, step time.Duration, n int) Report {
	now := a.now()
	maxWindow := time.Duration(len(a.buckets)) * time.Minute
	window = min(max(window, time.Minute), maxWindow)
	step = max(step.Truncate(time.Minute), time.Minute)
	last := now.Unix() / 60
	first := last - int64(window/time.Minute) + 1
	stepMin := int64(step / time.Minute)

	rep := Report{
		From: time.Unix(first*60, 0).UTC(), To: now.UTC(), Step: step.String(),
		Totals: map[string]uint64{}, Top: map[string][]KV{},
	}
	cats, statuses := map[string]uint64{}, map[string]uint64{}
	top := map[string]map[string]uint64{}
	for _, d := range dims {
		top[d] = map[string]uint64{}
	}

	a.mu.Lock()
	// Points are aligned to multiples of step so they are stable between
	// refreshes.
	for start := first - first%stepMin; start <= last; start += stepMin {
		p := Point{Time: time.Unix(start*60, 0).UTC()}
		for m := max(start, first); m < start+stepMin && m <= last; m++ {
			b := &a.buckets[m%int64(len(a.buckets))]
			if b.minute != m {
				continue
			}
			p.Requests += b.requests
			p.Allow += b.actions["allow"]
			p.Tarpit += b.actions["tarpit"]
			p.Block += b.actions["block"]
			p.ShadowBlock += b.actions["shadow_block"]
			for k, v := range b.actions {
				rep.Totals[k] += v
			}
			rep.Totals["requests"] += b.requests
			for k, v := range b.categories {
				cats[k] += v
			}
			for k, v := range b.statuses {
				statuses[k] += v
			}
			for _, d := range dims {
				for k, v := range b.top[d].m {
					top[d][k] += v
				}
			}
		}
		rep.Series = append(rep.Series, p)
	}
	a.mu.Unlock()

	rep.Categories = sorted(cats, 0)
	rep.Statuses = sorted(statuses, 0)
	for _, d := range dims {
		rep.Top[d] = sorted(top[d], n)
	}
	return rep
}

// sorted returns the entries by descending count (ties by key), at most n
// (0: all). It never returns nil, so JSON clients always get an array.
func sorted(m map[string]uint64, n int) []KV {
	out := make([]KV, 0, len(m))
	for k, v := range m {
		out = append(out, KV{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}
