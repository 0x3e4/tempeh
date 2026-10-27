// Package stats keeps per-minute aggregates of decisions for reporting:
// time series by action and top-N tables (clients, rules, paths, JA4),
// served as JSON for dashboards such as Grafana.
//
// Prometheus counters answer "how many"; these aggregates answer "who" and
// "what", which would be too high-cardinality for Prometheus labels.
package stats

import (
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Observation is what the edge reports for every request.
type Observation struct {
	Time         time.Time
	Action       string // allow | challenge | tarpit | block
	ShadowAction string
	Banned       bool
	Category     string
	Client       string
	Path         string
	JA4          string
	Country      string
	Host         string   // as returned by Host
	AIClient     string   // AI bot or agent: "GPTBot (verified)", "ClaudeBot (unverified)"
	MCPCall      string   // "docs: tools/call search": an MCP endpoint and what was asked of it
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
	Hosts          = "hosts"
	AIClients      = "ai_clients"
	MCPCalls       = "mcp_calls"
)

var dims = []string{Clients, BlockedClients, Rules, Paths, BlockedPaths, JA4, Countries, Hosts, AIClients, MCPCalls}

// Host normalizes a Host header for stats and filters: lowercase, without
// the port and a trailing dot. Anything that is not a plausible host name
// or IP address becomes "", so junk headers never get stats of their own.
func Host(h string) string {
	h = strings.ToLower(h)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"), ".")
	if h == "" || len(h) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return h
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
			return ""
		}
	}
	return h
}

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

// Aggregator holds one bucket per minute for the retention period, and
// optionally the same per host (see TrackHosts).
type Aggregator struct {
	mu      sync.Mutex
	buckets []bucket
	k       int
	now     func() time.Time

	hostsMu  sync.Mutex
	hosts    map[string]*hostSlot
	pinned   bool // only the configured hosts have slots
	maxHosts int
}

// hostSlot is a host with aggregates of its own.
type hostSlot struct {
	agg  *Aggregator
	last int64 // minute of the last observation
}

// hostTopK keeps per-host top-N tables smaller than the global ones: their
// memory is multiplied by the number of hosts.
const hostTopK = 10

// TrackHosts gives hosts aggregates of their own: the listed ones, or
// without a list the first limit hosts seen. Host headers come from clients,
// so the number of slots is bounded; a slot is freed once its host has had
// no traffic for the whole retention period.
func (a *Aggregator) TrackHosts(hosts []string, limit int) {
	a.hostsMu.Lock()
	defer a.hostsMu.Unlock()
	a.hosts, a.pinned, a.maxHosts = map[string]*hostSlot{}, len(hosts) > 0, limit
	for _, h := range hosts {
		if h = Host(h); h != "" {
			a.hosts[h] = a.newSlot()
		}
	}
}

func (a *Aggregator) newSlot() *hostSlot {
	return &hostSlot{agg: &Aggregator{buckets: make([]bucket, len(a.buckets)), k: min(a.k, hostTopK), now: a.now}}
}

// slot returns the aggregates for host, claiming a free slot if allowed.
func (a *Aggregator) slot(host string, minute int64) *hostSlot {
	a.hostsMu.Lock()
	defer a.hostsMu.Unlock()
	if a.hosts == nil || host == "" {
		return nil
	}
	s := a.hosts[host]
	if s == nil {
		if a.pinned || (len(a.hosts) >= a.maxHosts && !a.evictIdle(minute)) {
			return nil
		}
		s = a.newSlot()
		a.hosts[host] = s
	}
	s.last = max(s.last, minute)
	return s
}

func (a *Aggregator) evictIdle(minute int64) bool {
	for h, s := range a.hosts {
		if minute-s.last >= int64(len(a.buckets)) {
			delete(a.hosts, h)
			return true
		}
	}
	return false
}

// TrackedHosts lists the hosts with aggregates of their own.
func (a *Aggregator) TrackedHosts() []string {
	a.hostsMu.Lock()
	defer a.hostsMu.Unlock()
	out := make([]string, 0, len(a.hosts))
	for h := range a.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// QueryHost is Query for one host. ok is false when the host has no
// aggregates of its own.
func (a *Aggregator) QueryHost(host string, window, step time.Duration, n int) (rep Report, ok bool) {
	a.hostsMu.Lock()
	s := a.hosts[Host(host)]
	a.hostsMu.Unlock()
	if s == nil {
		return Report{}, false
	}
	return s.agg.Query(window, step, n), true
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
	if s := a.slot(o.Host, minute); s != nil {
		s.agg.Add(o)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	b := &a.buckets[minute%int64(len(a.buckets))]
	if b.minute > minute {
		// Older than the retention period: the bucket already holds a
		// newer minute. Events from other workers can arrive late.
		return
	}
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
	b.top[Hosts].add(o.Host)
	b.top[AIClients].add(o.AIClient)
	b.top[MCPCalls].add(o.MCPCall)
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
	Challenge   uint64    `json:"challenge"`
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
	// Host is set on a per-host report; Hosts lists the hosts that have
	// one (on the overall report).
	Host  string   `json:"host,omitempty"`
	Hosts []string `json:"hosts,omitempty"`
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
			p.Challenge += b.actions["challenge"]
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
