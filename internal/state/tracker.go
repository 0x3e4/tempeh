// Package state keeps per-client behaviour counters and bans in memory.
//
// Everything here is bounded: an attacker rotating through millions of
// addresses must not be able to exhaust memory, so the tracker holds a fixed
// maximum number of clients and evicts the least recently seen ones.
package state

import (
	"hash/maphash"
	"math"
	"math/bits"
	"net/netip"
	"sync"
	"time"
)

const numShards = 64

// counts are per-minute counters. paths is a 256-bit bitmap used for
// linear counting of distinct paths (fixed size, no allocations).
type counts struct {
	requests uint32
	errors   uint32
	notFound uint32
	cost     uint32 // what the requests cost the upstream (package cost)
	early    uint32 // requests before a Retry-After had passed
	paths    [4]uint64
}

type client struct {
	minute    int64 // unix minute the "cur" bucket belongs to
	cur, prev counts
	penalty   float64
	penaltyAt int64 // unix nanos of last penalty update
	lastSeen  int64
	retryAt   int64 // unix nanos a 429 or 503 asked the client to wait until
}

type shard struct {
	mu sync.Mutex
	m  map[netip.Addr]client
}

// Tracker counts what each client has been doing recently.
type Tracker struct {
	shards      [numShards]shard
	maxPerShard int
	halfLife    time.Duration
	seed        maphash.Seed
	now         func() time.Time
}

// Stats is a snapshot of a client's recent behaviour.
type Stats struct {
	Rate1m          int
	Errors1m        int
	NotFound1m      int
	DistinctPaths1m int
	Cost1m          int
	EarlyRetries1m  int
	Penalty         float64
}

// NewTracker creates a tracker for up to maxClients clients. Penalties decay
// by half every halfLife.
func NewTracker(maxClients int, halfLife time.Duration) *Tracker {
	t := &Tracker{
		maxPerShard: max(maxClients/numShards, 1),
		halfLife:    halfLife,
		seed:        maphash.MakeSeed(),
		now:         time.Now,
	}
	for i := range t.shards {
		t.shards[i].m = make(map[netip.Addr]client)
	}
	return t
}

// Key normalises an address into the unit we track. IPv6 clients usually
// control a whole /64, so they are tracked per /64 rather than per address.
func Key(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.Addr()
	}
	return a
}

func (t *Tracker) shard(k netip.Addr) *shard {
	b := k.As16()
	return &t.shards[maphash.Bytes(t.seed, b[:])%numShards]
}

// rotate moves c's buckets forward to the current minute.
func rotate(c *client, minute int64) {
	switch d := minute - c.minute; {
	case d == 0:
	case d == 1:
		c.prev, c.cur = c.cur, counts{}
	default:
		c.prev, c.cur = counts{}, counts{}
	}
	c.minute = minute
}

// ObserveRequest records a request and what it is expected to cost, and
// returns the client's stats including it.
func (t *Tracker) ObserveRequest(addr netip.Addr, path string, cost int) Stats {
	k := Key(addr)
	now := t.now()
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()

	c, ok := s.m[k]
	if !ok {
		t.evict(s)
	}
	rotate(&c, now.Unix()/60)
	c.cur.requests++
	c.cur.cost += uint32(max(cost, 0))
	if now.UnixNano() < c.retryAt {
		c.cur.early++
	}
	h := maphash.String(t.seed, path) & 0xff
	c.cur.paths[h>>6] |= 1 << (h & 63)
	c.lastSeen = now.UnixNano()
	s.m[k] = c
	return t.stats(&c, now)
}

// MaxRetryAfter caps how long a Retry-After keeps counting early requests.
const MaxRetryAfter = time.Hour

// ObserveResponse records the response status, adds penalty points to the
// client's reputation, and adds extraCost when the request cost more than
// expected. retryAfter is how long a 429 or 503 asked the client to wait
// (0: it didn't); requests before then count as early retries. It returns
// the client's penalty afterwards.
func (t *Tracker) ObserveResponse(addr netip.Addr, status int, penalty float64, extraCost int, retryAfter time.Duration) float64 {
	k := Key(addr)
	now := t.now()
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()

	c, ok := s.m[k]
	if !ok {
		return 0 // evicted in between; nothing to attach to
	}
	rotate(&c, now.Unix()/60)
	if status >= 400 {
		c.cur.errors++
	}
	if status == 404 {
		c.cur.notFound++
	}
	c.cur.cost += uint32(max(extraCost, 0))
	if retryAfter > 0 {
		c.retryAt = now.Add(min(retryAfter, MaxRetryAfter)).UnixNano()
	}
	if penalty > 0 {
		c.penalty = t.decayed(&c, now) + penalty
		c.penaltyAt = now.UnixNano()
	}
	s.m[k] = c
	return t.decayed(&c, now)
}

// Forgive clears a client's reputation penalty (e.g. when an operator
// unblocks it), so it is not immediately escalated again.
func (t *Tracker) Forgive(addr netip.Addr) {
	k := Key(addr)
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.m[k]; ok {
		c.penalty, c.penaltyAt = 0, 0
		s.m[k] = c
	}
}

// Lookup returns the stats of a client without recording anything.
func (t *Tracker) Lookup(addr netip.Addr) (Stats, bool) {
	k := Key(addr)
	now := t.now()
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[k]
	if !ok {
		return Stats{}, false
	}
	rotate(&c, now.Unix()/60)
	return t.stats(&c, now), true
}

// Len returns the number of tracked clients.
func (t *Tracker) Len() int {
	n := 0
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		n += len(s.m)
		s.mu.Unlock()
	}
	return n
}

func (t *Tracker) decayed(c *client, now time.Time) float64 {
	if c.penalty == 0 || t.halfLife <= 0 {
		return c.penalty
	}
	dt := float64(now.UnixNano()-c.penaltyAt) / float64(t.halfLife)
	p := c.penalty * math.Exp2(-dt)
	if p < 0.5 {
		return 0
	}
	return p
}

// stats estimates sliding one-minute values by weighting the previous
// minute's bucket by how much of it still falls into the window.
func (t *Tracker) stats(c *client, now time.Time) Stats {
	frac := 1 - float64(now.Unix()%60)/60
	est := func(cur, prev uint32) int { return int(float64(cur) + float64(prev)*frac + 0.5) }
	var union [4]uint64
	for i := range union {
		union[i] = c.cur.paths[i] | c.prev.paths[i]
	}
	return Stats{
		Rate1m:          est(c.cur.requests, c.prev.requests),
		Errors1m:        est(c.cur.errors, c.prev.errors),
		NotFound1m:      est(c.cur.notFound, c.prev.notFound),
		DistinctPaths1m: linearCount(union),
		Cost1m:          est(c.cur.cost, c.prev.cost),
		EarlyRetries1m:  est(c.cur.early, c.prev.early),
		Penalty:         math.Round(t.decayed(c, now)*10) / 10,
	}
}

// linearCount estimates the number of distinct items hashed into a 256-bit
// bitmap: n ≈ -m·ln(zeros/m).
func linearCount(bm [4]uint64) int {
	ones := 0
	for _, w := range bm {
		ones += bits.OnesCount64(w)
	}
	zeros := 256 - ones
	if zeros == 0 {
		return 1420 // saturated: m·ln(m)
	}
	return int(-256*math.Log(float64(zeros)/256) + 0.5)
}

// evict makes room in a full shard by dropping the least recently seen of a
// few sampled clients (Go randomises map iteration order).
func (t *Tracker) evict(s *shard) {
	if len(s.m) < t.maxPerShard {
		return
	}
	var victim netip.Addr
	oldest := int64(math.MaxInt64)
	n := 0
	for k, c := range s.m {
		if c.lastSeen < oldest {
			victim, oldest = k, c.lastSeen
		}
		if n++; n == 8 {
			break
		}
	}
	delete(s.m, victim)
}
