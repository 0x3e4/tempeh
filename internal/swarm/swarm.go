// Package swarm groups requests by how their clients look, so a scraper
// spread over thousands of residential addresses, each sending a request
// or two, shows up as the one client it is.
//
// Browsers of the same kind look alike too: thousands of people on the same
// Chrome share an ID. What sets a scraper's swarm apart is how its members
// behave together: each request asks for another page, nobody keeps a
// cookie, nobody arrives through a link. Stats carries those shares; the
// rules decide what is a swarm.
package swarm

import (
	"crypto/sha256"
	"encoding/hex"
	"hash/maphash"
	"math"
	"math/bits"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/onion"
)

// ID fingerprints a client by what it sends rather than where from: its TLS
// handshake, the set of headers, its User-Agent family, and the values of
// the headers browsers keep stable and scraping frameworks hard-code. Cookie
// and Referer are left out: whether a client sends them is measured within
// the swarm. IDs are the same on every worker and across restarts.
func ID(r *engine.Request) string {
	h := sha256.New()
	for _, s := range []string{r.TLS.JA4, r.Client.HeaderHash, r.Client.UAFamily,
		r.Header("accept-language"), r.Header("accept"), r.Header("accept-encoding")} {
		if len(s) > 256 {
			s = s[:256]
		}
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:6])
}

// Sample is what one request tells about its swarm.
type Sample struct {
	Client  netip.Addr
	URI     string // path and query
	Cookie  bool   // sent a Cookie header
	Referer bool   // sent a Referer header
	Cleared bool   // carried a valid challenge clearance
	// Returning carried a visitor cookie tempeh gave that client.
	Returning bool
	Cost      int // what it is expected to cost the upstream (package cost)

	// Shown to people, from the request that created the entry.
	Family, JA4, UA string
}

// Stats describe a swarm on one host over the last minute. Shares are
// fractions of its requests.
type Stats struct {
	Rate1m      int     `json:"rate_1m"`
	IPs1m       int     `json:"ips_1m"`  // distinct clients (IPv6 per /64)
	URIs1m      int     `json:"uris_1m"` // distinct paths with their query
	Cookieless  float64 `json:"cookieless"`
	Refererless float64 `json:"refererless"`
	Cleared     float64 `json:"cleared"`
	Returning   float64 `json:"returning"`
	Cost1m      int     `json:"cost_1m"`
	// Blocked is the share of requests tempeh blocked or challenged.
	Blocked float64 `json:"blocked"`
	// Penalty is the reputation the swarm's requests earned, all clients
	// together, decaying like a client's: the memory of a swarm that
	// rotates addresses, which each start clean.
	Penalty float64 `json:"penalty"`
}

// PerIP is the average number of requests per client.
func (s Stats) PerIP() float64 {
	if s.IPs1m == 0 {
		return 0
	}
	return float64(s.Rate1m) / float64(s.IPs1m)
}

// Spread is the share of requests that asked for something no other
// request of the swarm asked for: near 1 for a crawl, near 0 for a crowd
// reading the same page.
func (s Stats) Spread() float64 {
	if s.Rate1m == 0 {
		return 0
	}
	return math.Min(float64(s.URIs1m)/float64(s.Rate1m), 1)
}

// Summary is a swarm as listed for people.
type Summary struct {
	Host   string `json:"host"`
	ID     string `json:"id"`
	Family string `json:"family,omitempty"`
	JA4    string `json:"ja4,omitempty"`
	UA     string `json:"ua,omitempty"`
	Stats
	PerIP  float64 `json:"per_ip"`
	Spread float64 `json:"spread"`
	Ban    string  `json:"ban,omitempty"` // the ban that blocks it (set by the admin API)
}

const numShards = 16

type key struct{ host, id string }

type bucket struct {
	requests, cookies, referers, cleared, returning, blocked, cost uint32
	ips, uris                                                      hll
}

type entry struct {
	minute    int64 // unix minute of cur
	cur, prev bucket
	penalty   float64
	penaltyAt int64 // unix nanos of the last penalty
	family    string
	ja4, ua   string
	// others is what the other workers counted (cluster.redis), as of the
	// last exchange.
	others *entry
}

type shard struct {
	mu sync.Mutex
	m  map[key]*entry
	// dirty, with Share: the swarms changed since the last Export.
	dirty map[key]bool
}

// Tracker counts swarms per host, for a bounded number of them.
type Tracker struct {
	shards      [numShards]shard
	maxPerShard int
	halfLife    time.Duration
	seed        maphash.Seed
	now         func() time.Time
	shared      bool
}

// NewTracker tracks up to limit swarms. Each takes about 1 KB. Penalties
// halve every halfLife.
func NewTracker(limit int, halfLife time.Duration) *Tracker {
	t := &Tracker{maxPerShard: max(limit/numShards, 1), halfLife: halfLife, seed: maphash.MakeSeed(), now: time.Now}
	for i := range t.shards {
		t.shards[i].m = map[key]*entry{}
	}
	return t
}

// SetClock makes the tracker read the time from now, for tests that must
// not straddle a minute: the window weighs the minute before by the clock.
// Call it before the first Observe.
func (t *Tracker) SetClock(now func() time.Time) { t.now = now }

// Observe counts a request of swarm id on host and returns the swarm's
// stats including it.
func (t *Tracker) Observe(host, id string, s Sample) Stats {
	k := key{host, id}
	now := t.now()
	minute := now.Unix() / 60
	sh := &t.shards[maphash.String(t.seed, id)%numShards]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e := sh.m[k]
	if e == nil {
		t.evict(sh, now)
		ua := s.UA
		if len(ua) > 200 {
			ua = ua[:200]
		}
		e = &entry{minute: minute, family: s.Family, ja4: s.JA4, ua: ua}
		sh.m[k] = e
	}
	rotate(e, minute)
	b := &e.cur
	b.requests++
	if s.Cookie {
		b.cookies++
	}
	if s.Referer {
		b.referers++
	}
	if s.Cleared {
		b.cleared++
	}
	if s.Returning {
		b.returning++
	}
	b.cost += uint32(max(s.Cost, 0))
	a := s.Client.Unmap()
	if a.Is6() {
		a = onion.Prefix(a, 64).Addr() // a Tor circuit: its own
	}
	ab := a.As16()
	// Hashed without the seed: the other workers merge these.
	b.ips.add(hash(ab[:]))
	b.uris.add(hash([]byte(s.URI)))
	sh.touch(k)
	return e.stats(now, t.halfLife)
}

// Judge records what became of a request of swarm id on host: whether
// tempeh blocked or challenged it, and the penalty its client earned.
func (t *Tracker) Judge(host, id string, refused bool, penalty float64) {
	if !refused && penalty <= 0 {
		return
	}
	now := t.now()
	sh := &t.shards[maphash.String(t.seed, id)%numShards]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e := sh.m[key{host, id}]
	if e == nil {
		return
	}
	rotate(e, now.Unix()/60)
	if refused {
		e.cur.blocked++
	}
	if penalty > 0 {
		e.penalty = decayed(e.penalty, e.penaltyAt, now, t.halfLife) + penalty
		e.penaltyAt = now.UnixNano()
	}
	sh.touch(key{host, id})
}

// decayed is a penalty from at, halved every halfLife since.
func decayed(p float64, at int64, now time.Time, halfLife time.Duration) float64 {
	if p == 0 || halfLife <= 0 {
		return p
	}
	p *= math.Exp2(-float64(now.UnixNano()-at) / float64(halfLife))
	if p < 0.5 {
		return 0
	}
	return p
}

// AddCost adds what a request of swarm id on host cost beyond what was
// expected when it was observed.
func (t *Tracker) AddCost(host, id string, n int) {
	if n <= 0 {
		return
	}
	minute := t.now().Unix() / 60
	sh := &t.shards[maphash.String(t.seed, id)%numShards]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if e := sh.m[key{host, id}]; e != nil {
		rotate(e, minute)
		e.cur.cost += uint32(n)
		sh.touch(key{host, id})
	}
}

// evict makes room for a new entry: idle swarms go first, unless they
// still carry a penalty, otherwise the smallest of a few, so whoever
// floods the table with made-up fingerprints pushes out other small ones
// and not the swarm that matters.
func (t *Tracker) evict(sh *shard, now time.Time) {
	if len(sh.m) < t.maxPerShard {
		return
	}
	minute := now.Unix() / 60
	for k, e := range sh.m {
		if e.idle(minute, now, t.halfLife) {
			delete(sh.m, k)
			delete(sh.dirty, k)
		}
	}
	for len(sh.m) >= t.maxPerShard {
		var victim key
		least, n := uint32(math.MaxUint32), 0
		for k, e := range sh.m {
			if r := e.cur.requests + e.prev.requests; r < least {
				victim, least = k, r
			}
			if n++; n == 8 {
				break
			}
		}
		delete(sh.m, victim)
		delete(sh.dirty, victim)
	}
}

func rotate(e *entry, minute int64) {
	switch d := minute - e.minute; {
	case d == 0:
	case d == 1:
		e.prev, e.cur = e.cur, bucket{}
	default:
		e.prev, e.cur = bucket{}, bucket{}
	}
	e.minute = minute
}

// stats weighs the previous minute by how much of it is still inside the
// window, like state.Rates. Distinct counts take from the previous minute
// only what the current one hasn't seen.
func (e *entry) stats(now time.Time, halfLife time.Duration) Stats {
	penalty := decayed(e.penalty, e.penaltyAt, now, halfLife)
	if o := e.others; o != nil {
		m := *e
		m.others = nil
		ob := *o
		rotate(&ob, e.minute)
		m.cur.merge(&ob.cur)
		m.prev.merge(&ob.prev)
		e = &m
		penalty += decayed(o.penalty, o.penaltyAt, now, halfLife)
	}
	w := 1 - float64(now.Unix()%60)/60
	sum := func(cur, prev uint32) float64 { return float64(cur) + float64(prev)*w }
	distinct := func(cur, prev *hll) int {
		c := cur.estimate()
		if prev.empty() {
			return int(math.Round(c))
		}
		u := cur.union(prev).estimate()
		return int(math.Round(c + math.Max(u-c, 0)*w))
	}
	req := sum(e.cur.requests, e.prev.requests)
	share := func(n float64) float64 {
		if req == 0 {
			return 0
		}
		return math.Min(n/req, 1)
	}
	rate := int(math.Round(req))
	return Stats{ // an estimate never counts more clients or URIs than requests
		Rate1m:      rate,
		IPs1m:       min(distinct(&e.cur.ips, &e.prev.ips), rate),
		URIs1m:      min(distinct(&e.cur.uris, &e.prev.uris), rate),
		Cookieless:  1 - share(sum(e.cur.cookies, e.prev.cookies)),
		Refererless: 1 - share(sum(e.cur.referers, e.prev.referers)),
		Cleared:     share(sum(e.cur.cleared, e.prev.cleared)),
		Returning:   share(sum(e.cur.returning, e.prev.returning)),
		Cost1m:      int(math.Round(sum(e.cur.cost, e.prev.cost))),
		Blocked:     share(sum(e.cur.blocked, e.prev.blocked)),
		Penalty:     math.Round(penalty),
	}
}

// Top lists the swarms of the last minute with the most clients, on host
// or on all hosts.
func (t *Tracker) Top(host string, n int) []Summary {
	now := t.now()
	minute := now.Unix() / 60
	var out []Summary
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for k, e := range sh.m {
			if host != "" && k.host != host || e.idle(minute, now, t.halfLife) {
				continue
			}
			rotate(e, minute)
			st := e.stats(now, t.halfLife)
			if st.Rate1m == 0 && st.Penalty == 0 {
				continue
			}
			out = append(out, Summary{Host: k.host, ID: k.id, Family: e.family, JA4: e.ja4, UA: e.ua,
				Stats: st, PerIP: st.PerIP(), Spread: st.Spread()})
		}
		sh.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IPs1m != out[j].IPs1m {
			return out[i].IPs1m > out[j].IPs1m
		}
		if out[i].Rate1m != out[j].Rate1m {
			return out[i].Rate1m > out[j].Rate1m
		}
		return out[i].Host+out[i].ID < out[j].Host+out[j].ID
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Len is the number of swarms tracked.
func (t *Tracker) Len() int {
	n := 0
	for i := range t.shards {
		t.shards[i].mu.Lock()
		n += len(t.shards[i].m)
		t.shards[i].mu.Unlock()
	}
	return n
}

// hll is a HyperLogLog with 256 registers: about 6.5% error, in 256 bytes,
// however many addresses a swarm uses.
type hll [hllM]uint8

const (
	hllP = 8
	hllM = 1 << hllP
)

func (h *hll) add(x uint64) {
	i := x >> (64 - hllP)
	r := uint8(bits.LeadingZeros64(x<<hllP|1<<(hllP-1))) + 1
	if r > h[i] {
		h[i] = r
	}
}

func (h *hll) empty() bool { return *h == hll{} }

func (h *hll) union(o *hll) *hll {
	u := *h
	for i, r := range o {
		if r > u[i] {
			u[i] = r
		}
	}
	return &u
}

func (h *hll) estimate() float64 {
	sum, zeros := 0.0, 0
	for _, r := range h {
		sum += 1 / float64(uint64(1)<<r)
		if r == 0 {
			zeros++
		}
	}
	const m = float64(hllM)
	e := 0.7213 / (1 + 1.079/m) * m * m / sum
	if e <= 2.5*m && zeros > 0 {
		e = m * math.Log(m/float64(zeros)) // small counts: linear counting
	}
	return e
}
