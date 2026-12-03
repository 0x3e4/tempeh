// Package stats keeps per-minute aggregates of decisions for reporting:
// time series by action and top-N tables (clients, rules, paths, JA4),
// served as JSON for dashboards such as Grafana.
//
// Prometheus counters answer "how many"; these aggregates answer "who" and
// "what", which would be too high-cardinality for Prometheus labels.
package stats

import (
	"maps"
	"sort"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// Observation is what the edge reports for every request.
type Observation struct {
	Time          time.Time
	Action        string // allow | challenge | tarpit | labyrinth | block
	ShadowAction  string
	Banned        bool
	Category      string
	Client        string
	Path          string
	JA4           string
	Country       string
	Host          string // as returned by Host
	RefusedHost   string // a host tempeh doesn't serve (hosts), counted here instead of Host
	ResponseBytes int64  // the body of a forwarded response
	Saved         bool   // tempeh answered in the upstream's place
	SavedBytes    int64  // what the upstream would have sent, estimated
	// CacheAsked: on a host the cache keeps (cache.hosts); Cached: answered
	// from it, ResponseBytes of it sent without the upstream.
	CacheAsked, Cached bool
	// RoomState is what the waiting room did with it (engine.RoomInfo.State);
	// RoomWaited how long its ticket waited, in seconds, when it was let in
	// from the queue (0 not known).
	RoomState  string
	RoomWaited int64
	AIClient   string   // AI bot or agent: "GPTBot (verified)", "ClaudeBot (not verified)"
	MCPCall    string   // "docs: tools/call search": an MCP endpoint and what was asked of it
	Network    string   // "AS24940 Hetzner Online GmbH"
	Bot        string   // any declared bot: "Googlebot (verified)", "(not verified)", "(unverifiable)"
	BotBand    string   // the bot score's band: "80-100"
	Rules      []string // ids of matched rules (enforced and shadow)
	Status     int
	// Login is the login endpoint the request tried (login.endpoints),
	// LoginFailed says the upstream refused it, LoginAccount is the
	// account's pseudonym.
	Login        string
	LoginFailed  bool
	LoginAccount string
	// What the client's TLS hello said (TLSKeys): its version, its first
	// protocol, the JA4's cipher and extension hashes, and the cipher suites
	// it offered by name ("other" for one not known).
	TLSVersion, ALPN, CipherHash, ExtensionHash string
	Ciphers                                     []string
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
	Networks       = "networks"
	// MisdirectedHosts are the hosts clients asked for that tempeh does
	// not serve: yours, missing from hosts, or a scanner's guess.
	MisdirectedHosts = "misdirected_hosts"
	// Bots are the declared bots, verified or not; BotScores the bands of
	// the bot score (classify.ScoreBand).
	Bots      = "bots"
	BotScores = "bot_scores"
	// Logins are the tries per login endpoint, LoginFailures the failed
	// ones, LoginAccounts the accounts of failed tries (pseudonyms): over
	// any window, where the login tracker sees only login.window.
	Logins        = "logins"
	LoginFailures = "login_failures"
	LoginAccounts = "login_accounts"
	// The TLS of the clients: versions, first protocols (ALPN), the cipher
	// suites offered (each hello counts every one it offers), and the JA4's
	// cipher and extension hashes.
	TLSVersions     = "tls_versions"
	ALPNs           = "alpn"
	CipherSuites    = "ciphers"
	CipherHashes    = "ja4_b"
	ExtensionHashes = "ja4_c"
)

// maxCiphers bounds the cipher suites one hello counts: a browser offers
// about 15, and names not known are one "other".
const maxCiphers = 64

var dims = []string{Clients, BlockedClients, Rules, Paths, BlockedPaths, JA4, Countries, Hosts, AIClients, MCPCalls, Networks, MisdirectedHosts, Bots, BotScores,
	Logins, LoginFailures, LoginAccounts, TLSVersions, ALPNs, CipherSuites, CipherHashes, ExtensionHashes}

// whole are the dimensions shown whole, never cut to the top n: their keys
// are the configured login endpoints, few.
var whole = map[string]bool{Logins: true, LoginFailures: true}

// Host normalizes a Host header for stats and filters; see
// engine.NormalizeHost.
func Host(h string) string { return engine.NormalizeHost(h) }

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
	minute                     int64
	requests                   uint64
	response                   uint64 // bytes of forwarded responses
	saved                      uint64 // requests kept from the upstream
	savedBytes                 uint64 // what they would have cost, estimated
	cacheAsked                 uint64 // requests on the hosts the cache keeps
	cached                     uint64 // of them, answered from it
	cachedBytes                uint64 // and the bytes it sent
	roomLetIn, roomTurnedAway  uint64 // the waiting room: let in, turned away (full, rejected)
	roomWaitedSum, roomWaitedN uint64 // the seconds those let in from the queue waited
	roomWaiting                uint64 // the most waiting at once (RoomWaiting)
	actions                    map[string]uint64
	categories                 map[string]uint64
	statuses                   map[string]uint64
	countries                  map[string]uint64 // exact, unlike top: see countCountry
	top                        map[string]*topK
}

// Aggregator holds one bucket per minute for the retention period, and
// optionally the same per host (see TrackHosts).
type Aggregator struct {
	mu      sync.Mutex
	buckets []bucket
	k       int
	now     func() time.Time

	hist *history // the days; nil on a host's aggregates
	// sealed are minutes put back from the store (RestoreMinute): a replayed
	// decision of one counts for the days only. nil once unsealed.
	sealed map[int64]bool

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

// maxCountries bounds the exact country counts: ISO 3166 has about 250
// codes, and geo.Normalize lets only two letters or digits through, but a
// trusted proxy that forwards whatever a client sent could still make up
// a thousand. Past it, a new code is not counted.
const maxCountries = 300

// countCountry counts a request of country c exactly, as a map needs every
// country and its true count, where the top tables keep the busiest.
func countCountry(m map[string]uint64, c string) {
	if c == "" {
		return
	}
	if _, ok := m[c]; ok || len(m) < maxCountries {
		m[c]++
	}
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

// HostRequests counts the requests of every host with aggregates of its own
// in the last window. Unlike the hosts table, which keeps the busiest, it is
// exact and has a row for each of them, quiet hosts included.
func (a *Aggregator) HostRequests(window time.Duration) map[string]uint64 {
	a.hostsMu.Lock()
	slots := maps.Clone(a.hosts)
	a.hostsMu.Unlock()
	out := make(map[string]uint64, len(slots))
	for h, s := range slots {
		out[h] = s.agg.requests(window)
	}
	return out
}

func (a *Aggregator) requests(window time.Duration) (n uint64) {
	first, last := a.span(window)
	a.mu.Lock()
	defer a.mu.Unlock()
	for m := first; m <= last; m++ {
		if b := &a.buckets[m%int64(len(a.buckets))]; b.minute == m {
			n += b.requests
		}
	}
	return n
}

// span is the first and last minute of the last window, within the retention.
func (a *Aggregator) span(window time.Duration) (first, last int64) {
	window = min(max(window, time.Minute), time.Duration(len(a.buckets))*time.Minute)
	last = a.now().Unix() / 60
	return last - int64(window/time.Minute) + 1, last
}

// New keeps retention worth of minute buckets, each tracking up to k keys
// per top-N dimension.
func New(retention time.Duration, k int) *Aggregator {
	n := max(int(retention/time.Minute), 1)
	return &Aggregator{buckets: make([]bucket, n), k: k, now: time.Now}
}

const maxPathLen = 200

// PathKey is the path as the top-N tables count it: normalized and cut.
func PathKey(path string) string { return cutPath(engine.NormalizePath(path)) }

func cutPath(path string) string {
	if len(path) > maxPathLen {
		return path[:maxPathLen]
	}
	return path
}

// Add records one observation.
func (a *Aggregator) Add(o Observation) {
	minute := o.Time.Unix() / 60
	path := cutPath(o.Path)
	// Keys a client can make long, kept for days.
	o.MCPCall, o.AIClient, o.Network = cutPath(o.MCPCall), cutPath(o.AIClient), cutPath(o.Network)
	o.Bot, o.BotBand = cutPath(o.Bot), cutPath(o.BotBand)
	o.RefusedHost = cutPath(o.RefusedHost)
	o.Login, o.LoginAccount = cutPath(o.Login), cutPath(o.LoginAccount)
	blocked := o.Action == "block"
	s := a.slot(o.Host, minute)
	a.mu.Lock()
	sealed := a.sealed[minute]
	a.mu.Unlock()
	if s != nil && !sealed {
		s.agg.Add(o)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hist != nil {
		a.tallyDay(&o, path, s != nil)
	}
	if sealed {
		return // the minute came back from the store with this decision in it
	}
	b := &a.buckets[minute%int64(len(a.buckets))]
	if b.minute > minute {
		// Older than the retention period: the bucket already holds a
		// newer minute. Events from other workers can arrive late.
		return
	}
	if b.minute != minute {
		*b = bucket{minute: minute, actions: map[string]uint64{}, categories: map[string]uint64{},
			statuses: map[string]uint64{}, countries: map[string]uint64{}, top: map[string]*topK{}}
		for _, d := range dims {
			b.top[d] = &topK{k: a.k}
		}
	}
	b.requests++
	b.response += uint64(max(o.ResponseBytes, 0))
	if o.Saved {
		b.saved++
		b.savedBytes += uint64(max(o.SavedBytes, 0))
	}
	if o.CacheAsked {
		b.cacheAsked++
	}
	if o.Cached {
		b.cached++
		b.cachedBytes += uint64(max(o.ResponseBytes, 0))
	}
	b.room(&o)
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
	countCountry(b.countries, o.Country)
	b.top[Hosts].add(o.Host)
	b.top[AIClients].add(o.AIClient)
	b.top[MCPCalls].add(o.MCPCall)
	b.top[Networks].add(o.Network)
	b.top[MisdirectedHosts].add(o.RefusedHost)
	b.top[Bots].add(o.Bot)
	b.top[BotScores].add(o.BotBand)
	b.top[TLSVersions].add(o.TLSVersion)
	b.top[ALPNs].add(o.ALPN)
	b.top[CipherHashes].add(o.CipherHash)
	b.top[ExtensionHashes].add(o.ExtensionHash)
	for _, c := range o.Ciphers[:min(len(o.Ciphers), maxCiphers)] {
		b.top[CipherSuites].add(c)
	}
	b.top[Logins].add(o.Login)
	if o.Login != "" && o.LoginFailed {
		b.top[LoginFailures].add(o.Login)
		b.top[LoginAccounts].add(o.LoginAccount)
	}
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
	Labyrinth   uint64    `json:"labyrinth,omitempty"`
	Block       uint64    `json:"block"`
	ShadowBlock uint64    `json:"shadow_block"`
	// What went through and what was kept from the upstream, the bytes of
	// the latter estimated.
	ResponseBytes uint64 `json:"response_bytes"`
	SavedRequests uint64 `json:"saved_requests"`
	SavedBytes    uint64 `json:"saved_bytes"`
	// Requests on the hosts the cache keeps, those answered from it, and
	// the bytes it sent.
	CacheRequests  uint64 `json:"cache_requests,omitempty"`
	CachedRequests uint64 `json:"cached_requests,omitempty"`
	CachedBytes    uint64 `json:"cached_bytes,omitempty"`
	// The waiting room: those let in and turned away, the most that waited
	// at once, and how long those let in from the queue waited, on average.
	RoomLetIn       uint64 `json:"room_let_in,omitempty"`
	RoomTurnedAway  uint64 `json:"room_turned_away,omitempty"`
	RoomWaiting     uint64 `json:"room_waiting,omitempty"`
	RoomWaitSeconds uint64 `json:"room_wait_seconds,omitempty"`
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
	// Countries counts the requests of every country seen, exactly, not
	// only the top ones: there are a few hundred codes at most
	// (maxCountries), and a map needs them all.
	Countries []KV `json:"countries"`
	// Host is set on a per-host report; Hosts lists the hosts that have
	// one and HostRequests counts their requests (on the overall report).
	Host         string            `json:"host,omitempty"`
	Hosts        []string          `json:"hosts,omitempty"`
	HostRequests map[string]uint64 `json:"host_requests,omitempty"`
	// Lifetime is on the overall report, over all days.
	Lifetime *Lifetime `json:"lifetime,omitempty"`
}

// Query aggregates the last window, with series points every step and n
// rows per top-N table. Top-N counts are approximate (see topK).
func (a *Aggregator) Query(window, step time.Duration, n int) Report {
	first, last := a.span(window)
	step = max(step.Truncate(time.Minute), time.Minute)
	stepMin := int64(step / time.Minute)

	rep := Report{
		From: time.Unix(first*60, 0).UTC(), To: a.now().UTC(), Step: step.String(),
		Totals: map[string]uint64{}, Top: map[string][]KV{},
	}
	cats, statuses, countries := map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
	top := map[string]map[string]uint64{}
	for _, d := range dims {
		top[d] = map[string]uint64{}
	}

	a.mu.Lock()
	// Points are aligned to multiples of step so they are stable between
	// refreshes.
	var waitedSum, waitedN uint64
	for start := first - first%stepMin; start <= last; start += stepMin {
		p := Point{Time: time.Unix(start*60, 0).UTC()}
		var sum, n uint64
		for m := max(start, first); m < start+stepMin && m <= last; m++ {
			b := &a.buckets[m%int64(len(a.buckets))]
			if b.minute != m {
				continue
			}
			p.Requests += b.requests
			p.Allow += b.actions["allow"]
			p.Challenge += b.actions["challenge"]
			p.Tarpit += b.actions["tarpit"]
			p.Labyrinth += b.actions["labyrinth"]
			p.Block += b.actions["block"]
			p.ShadowBlock += b.actions["shadow_block"]
			p.ResponseBytes += b.response
			p.SavedRequests += b.saved
			p.SavedBytes += b.savedBytes
			p.CacheRequests += b.cacheAsked
			p.CachedRequests += b.cached
			p.CachedBytes += b.cachedBytes
			p.RoomLetIn += b.roomLetIn
			p.RoomTurnedAway += b.roomTurnedAway
			p.RoomWaiting = max(p.RoomWaiting, b.roomWaiting)
			sum, n = sum+b.roomWaitedSum, n+b.roomWaitedN
			rep.Totals["room_let_in"] += b.roomLetIn
			rep.Totals["room_turned_away"] += b.roomTurnedAway
			rep.Totals["room_waiting"] = max(rep.Totals["room_waiting"], b.roomWaiting)
			for k, v := range b.actions {
				rep.Totals[k] += v
			}
			rep.Totals["requests"] += b.requests
			rep.Totals["response_bytes"] += b.response
			rep.Totals["saved_requests"] += b.saved
			rep.Totals["saved_bytes"] += b.savedBytes
			rep.Totals["cache_requests"] += b.cacheAsked
			rep.Totals["cached_requests"] += b.cached
			rep.Totals["cached_bytes"] += b.cachedBytes
			for k, v := range b.categories {
				cats[k] += v
			}
			for k, v := range b.statuses {
				statuses[k] += v
			}
			for k, v := range b.countries {
				countries[k] += v
			}
			for _, d := range dims {
				for k, v := range b.top[d].m {
					top[d][k] += v
				}
			}
		}
		if n > 0 {
			p.RoomWaitSeconds = sum / n
		}
		waitedSum, waitedN = waitedSum+sum, waitedN+n
		rep.Series = append(rep.Series, p)
	}
	a.mu.Unlock()
	if waitedN > 0 {
		rep.Totals["room_wait_seconds"] = waitedSum / waitedN
	}

	rep.Categories = Sorted(cats, 0)
	rep.Statuses = Sorted(statuses, 0)
	rep.Countries = Sorted(countries, 0)
	for _, d := range dims {
		if whole[d] {
			rep.Top[d] = Sorted(top[d], 0)
		} else {
			rep.Top[d] = Sorted(top[d], n)
		}
	}
	return rep
}

// Sorted returns the entries by descending count (ties by key), at most n
// (0: all). It never returns nil, so JSON clients always get an array.
func Sorted(m map[string]uint64, n int) []KV {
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

// room counts what the waiting room did with a request: let in (and how
// long its ticket waited), or turned away.
func (b *bucket) room(o *Observation) {
	switch o.RoomState {
	case "let_in":
		b.roomLetIn++
		if o.RoomWaited > 0 {
			b.roomWaitedSum += uint64(o.RoomWaited)
			b.roomWaitedN++
		}
	case "full", "rejected":
		b.roomTurnedAway++
	}
}

// RoomWaiting notes how many wait in each host's waiting room at at, as
// the rooms last read their queues: the most of a minute is kept, for each
// host's own minutes and, all of them together, for every host's.
func (a *Aggregator) RoomWaiting(at time.Time, waiting map[string]int64) {
	minute := at.Unix() / 60
	var all int64
	for host, n := range waiting {
		n = max(n, 0)
		all += n
		if s := a.slot(host, minute); s != nil {
			s.agg.roomWaitingAt(minute, n)
		}
	}
	a.roomWaitingAt(minute, all)
}

func (a *Aggregator) roomWaitingAt(minute, waiting int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sealed[minute] {
		return
	}
	b := &a.buckets[minute%int64(len(a.buckets))]
	if b.minute > minute {
		return
	}
	if b.minute != minute {
		*b = bucket{minute: minute, actions: map[string]uint64{}, categories: map[string]uint64{},
			statuses: map[string]uint64{}, countries: map[string]uint64{}, top: map[string]*topK{}}
		for _, d := range dims {
			b.top[d] = &topK{k: a.k}
		}
	}
	b.roomWaiting = max(b.roomWaiting, uint64(waiting))
}
