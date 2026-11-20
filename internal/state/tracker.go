// Package state keeps per-client behaviour counters and bans in memory.
//
// Everything here is bounded: an attacker rotating through millions of
// addresses must not be able to exhaust memory, so the tracker holds a fixed
// maximum number of clients and evicts the least recently seen ones.
package state

import (
	"encoding/binary"
	"hash/maphash"
	"math"
	"math/bits"
	"net/netip"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/onion"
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

func (c *counts) add(o *counts) {
	c.requests += o.requests
	c.errors += o.errors
	c.notFound += o.notFound
	c.cost += o.cost
	c.early += o.early
	for i := range c.paths {
		c.paths[i] |= o.paths[i]
	}
}

// buckets are the counts of the current and the previous minute.
type buckets struct {
	minute    int64 // unix minute the "cur" bucket belongs to
	cur, prev counts
}

// rotate moves the buckets forward to minute.
func (b *buckets) rotate(minute int64) {
	switch d := minute - b.minute; {
	case d == 0:
	case d == 1:
		b.prev, b.cur = b.cur, counts{}
	default:
		b.prev, b.cur = counts{}, counts{}
	}
	b.minute = minute
}

type client struct {
	buckets // the client's own requests
	// cross counts the requests another site's page made the client's
	// browser send (ObserveRequestSite): the rules on its own requests
	// do not see them, so such a page cannot run up the client's counts.
	cross     buckets
	penalty   float64
	penaltyAt int64 // unix nanos of last penalty update
	lastSeen  int64
	retryAt   int64 // unix nanos a 429 or 503 asked the client to wait until
	// crossRetryAt is the same for a response to a cross-site request:
	// the client's own requests are not early for it.
	crossRetryAt int64
	// others is what the other workers counted (cluster.redis), as of
	// the last exchange.
	others *client
}

// rotate moves both sets of buckets forward to minute.
func (c *client) rotate(minute int64) {
	c.buckets.rotate(minute)
	c.cross.rotate(minute)
}

// counted are the buckets a request of the kind counts in.
func (c *client) counted(cross bool) *buckets {
	if cross {
		return &c.cross
	}
	return &c.buckets
}

type shard struct {
	mu sync.Mutex
	m  map[netip.Addr]client
	// With Share: the clients changed since the last Export, and the
	// resets (Forgive) to pass on.
	dirty  map[netip.Addr]bool
	resets map[netip.Addr]int64
}

// Tracker counts what each client has been doing recently.
type Tracker struct {
	shards      [numShards]shard
	maxPerShard int
	halfLife    time.Duration
	seed        maphash.Seed
	now         func() time.Time
	shared      bool

	// Fetch, if set, gets the other workers' counters of a client before
	// Lookup reports them (cluster.redis).
	Fetch func(key string)
	// Name and Resolve, if set, are what a client is shared under through
	// Redis and back (its pseudonym with privacy.addresses: pseudonymize);
	// by default its address.
	Name    func(netip.Addr) string
	Resolve func(string) (netip.Addr, bool)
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

// Share starts recording what changed, for Export. Call it before the
// first request.
func (t *Tracker) Share() {
	t.shared = true
	for i := range t.shards {
		t.shards[i].dirty = map[netip.Addr]bool{}
		t.shards[i].resets = map[netip.Addr]int64{}
	}
}

// Key normalises an address into the unit we track. IPv6 clients usually
// control a whole /64, so they are tracked per /64 rather than per address;
// a Tor circuit is a client of its own (package onion).
func Key(a netip.Addr) netip.Addr {
	if a = a.Unmap(); a.Is4() {
		return a
	}
	return onion.Prefix(a, 64).Addr()
}

func (t *Tracker) shard(k netip.Addr) *shard {
	b := k.As16()
	return &t.shards[maphash.Bytes(t.seed, b[:])%numShards]
}

func (s *shard) touch(k netip.Addr) {
	if s.dirty != nil {
		s.dirty[k] = true
	}
}

// ObserveRequest records a request and what it is expected to cost, and
// returns the client's stats including it.
func (t *Tracker) ObserveRequest(addr netip.Addr, path string, cost int) Stats {
	return t.ObserveRequestSite(addr, path, cost, false)
}

// ObserveRequestSite is ObserveRequest for a request that another site's
// page made the client's browser send (cross), or not. Such requests
// count apart: the stats returned for the client's own requests leave
// them out, so a page elsewhere cannot run up its counts (a flood of
// embeds would trip the rate rules on the visitor's own page views),
// while the stats of a cross-site request hold everything.
func (t *Tracker) ObserveRequestSite(addr netip.Addr, path string, cost int, cross bool) Stats {
	k := Key(addr)
	now := t.now()
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()

	c, ok := s.m[k]
	if !ok {
		t.evict(s)
	}
	c.rotate(now.Unix() / 60)
	b := c.counted(cross)
	b.cur.requests++
	b.cur.cost += uint32(max(cost, 0))
	retryAt := c.retryAt
	if c.others != nil {
		retryAt = max(retryAt, c.others.retryAt)
	}
	if cross {
		retryAt = max(retryAt, c.crossRetryAt)
		if c.others != nil {
			retryAt = max(retryAt, c.others.crossRetryAt)
		}
	}
	if now.UnixNano() < retryAt {
		b.cur.early++
	}
	// The same path sets the same bit on every worker: the bitmaps of a
	// cluster are merged.
	h := cluster.Hash(path) & 0xff
	b.cur.paths[h>>6] |= 1 << (h & 63)
	c.lastSeen = now.UnixNano()
	s.m[k] = c
	s.touch(k)
	return t.stats(&c, now, cross)
}

// MaxRetryAfter caps how long a Retry-After keeps counting early requests.
const MaxRetryAfter = time.Hour

// ObserveResponse records the response status, adds penalty points to the
// client's reputation, and adds extraCost when the request cost more than
// expected. retryAfter is how long a 429 or 503 asked the client to wait
// (0: it didn't); requests before then count as early retries. It returns
// the client's penalty afterwards.
func (t *Tracker) ObserveResponse(addr netip.Addr, status int, penalty float64, extraCost int, retryAfter time.Duration) float64 {
	return t.ObserveResponseUpTo(addr, status, penalty, extraCost, retryAfter, math.Inf(1), false)
}

// ObserveResponseUpTo is ObserveResponse adding penalty only as far as the
// client's reputation, with what other workers counted, stays at or below
// ceiling: a cap no burst of concurrent requests gets past, since it is
// taken under the lock that adds. cross: the response to a cross-site
// request (ObserveRequestSite), counted with those.
func (t *Tracker) ObserveResponseUpTo(addr netip.Addr, status int, penalty float64, extraCost int, retryAfter time.Duration, ceiling float64, cross bool) float64 {
	k := Key(addr)
	now := t.now()
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()

	c, ok := s.m[k]
	if !ok {
		return 0 // evicted in between; nothing to attach to
	}
	c.rotate(now.Unix() / 60)
	b := c.counted(cross)
	if status >= 400 {
		b.cur.errors++
	}
	if status == 404 {
		b.cur.notFound++
	}
	b.cur.cost += uint32(max(extraCost, 0))
	if retryAfter > 0 {
		at := now.Add(min(retryAfter, MaxRetryAfter)).UnixNano()
		if cross {
			c.crossRetryAt = at
		} else {
			c.retryAt = at
		}
	}
	if penalty > 0 && !math.IsInf(ceiling, 1) {
		total := t.decayed(&c, now)
		if c.others != nil {
			total += t.decayed(c.others, now)
		}
		penalty = min(penalty, max(0, ceiling-total))
	}
	if penalty > 0 {
		c.penalty = t.decayed(&c, now) + penalty
		c.penaltyAt = now.UnixNano()
	}
	s.m[k] = c
	s.touch(k)
	p := t.decayed(&c, now)
	if c.others != nil {
		p += t.decayed(c.others, now)
	}
	return p
}

// Forgive clears a client's reputation penalty (e.g. when an operator
// unblocks it), so it is not immediately escalated again. With Share, every
// worker forgets it.
func (t *Tracker) Forgive(addr netip.Addr) {
	k := Key(addr)
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.m[k]; ok {
		c.penalty, c.penaltyAt = 0, 0
		if c.others != nil {
			c.others.penalty = 0
		}
		s.m[k] = c
	}
	if s.resets != nil {
		s.resets[k] = t.now().UnixNano()
	}
}

// Lookup returns the stats of a client without recording anything.
func (t *Tracker) Lookup(addr netip.Addr) (Stats, bool) {
	k := Key(addr)
	if t.Fetch != nil {
		t.Fetch(t.name(k))
	}
	now := t.now()
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[k]
	if !ok {
		return Stats{}, false
	}
	c.rotate(now.Unix() / 60)
	return t.stats(&c, now, true), true // everything the client sent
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
	return decay(c.penalty, c.penaltyAt, now, t.halfLife)
}

func decay(p float64, at int64, now time.Time, halfLife time.Duration) float64 {
	if p == 0 || halfLife <= 0 {
		return p
	}
	p *= math.Exp2(-float64(now.UnixNano()-at) / float64(halfLife))
	if p < 0.5 {
		return 0
	}
	return p
}

// stats estimates sliding one-minute values by weighting the previous
// minute's bucket by how much of it still falls into the window: of the
// client's own requests, and with all the cross-site requests too.
func (t *Tracker) stats(c *client, now time.Time, all bool) Stats {
	b := c.buckets
	add := func(o buckets) {
		o.rotate(b.minute)
		b.cur.add(&o.cur)
		b.prev.add(&o.prev)
	}
	if all {
		add(c.cross)
	}
	penalty := t.decayed(c, now)
	if o := c.others; o != nil {
		add(o.buckets)
		if all {
			add(o.cross)
		}
		penalty += t.decayed(o, now)
	}
	frac := 1 - float64(now.Unix()%60)/60
	est := func(cur, prev uint32) int { return int(float64(cur) + float64(prev)*frac + 0.5) }
	var union [4]uint64
	for i := range union {
		union[i] = b.cur.paths[i] | b.prev.paths[i]
	}
	return Stats{
		Rate1m:          est(b.cur.requests, b.prev.requests),
		Errors1m:        est(b.cur.errors, b.prev.errors),
		NotFound1m:      est(b.cur.notFound, b.prev.notFound),
		DistinctPaths1m: linearCount(union),
		Cost1m:          est(b.cur.cost, b.prev.cost),
		EarlyRetries1m:  est(b.cur.early, b.prev.early),
		Penalty:         math.Round(penalty*10) / 10,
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
	delete(s.dirty, victim)
}

// name is what client k is shared under.
func (t *Tracker) name(k netip.Addr) string {
	if t.Name != nil {
		return t.Name(k)
	}
	return k.String()
}

// resolve is the client a shared name stands for.
func (t *Tracker) resolve(name string) (netip.Addr, bool) {
	if t.Resolve != nil {
		return t.Resolve(name)
	}
	k, err := netip.ParseAddr(name)
	return k, err == nil
}

// Export implements cluster.Table: this worker's counters of the clients
// changed since the last call.
func (t *Tracker) Export(now time.Time) []cluster.Entry {
	var out []cluster.Entry
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		for k := range s.dirty {
			c, ok := s.m[k]
			if !ok {
				continue
			}
			c.rotate(now.Unix() / 60)
			until := time.Unix(0, max(c.lastSeen+int64(2*time.Minute), c.retryAt, c.crossRetryAt))
			if p := t.decayed(&c, now); p > 0 {
				// When it has decayed below what counts.
				until = maxTime(until, now.Add(time.Duration(float64(t.halfLife)*math.Log2(p/0.5))))
			}
			e := cluster.Entry{Key: t.name(k), Value: encodeClient(&c), Until: until, Reset: s.resets[k]}
			delete(s.resets, k)
			out = append(out, e)
		}
		for k, at := range s.resets {
			out = append(out, cluster.Entry{Key: t.name(k), Reset: at, Until: now})
		}
		clear(s.dirty)
		clear(s.resets)
		s.mu.Unlock()
	}
	return out
}

// Import implements cluster.Table: the other workers' counters of a
// client.
func (t *Tracker) Import(key string, vals [][]byte, reset int64, now time.Time) {
	k, ok := t.resolve(key)
	if !ok {
		return // a client this worker never saw, by a pseudonym
	}
	var o client
	o.minute = now.Unix() / 60
	o.cross.minute = o.minute
	for _, v := range vals {
		var w client
		if !decodeClient(v, &w) {
			continue
		}
		w.rotate(o.minute)
		o.cur.add(&w.cur)
		o.prev.add(&w.prev)
		o.cross.cur.add(&w.cross.cur)
		o.cross.prev.add(&w.cross.prev)
		// A penalty from the future (a clock ahead) would grow, not decay.
		w.penaltyAt = min(w.penaltyAt, now.UnixNano())
		if w.penaltyAt > reset { // not forgiven since
			o.penalty += t.decayed(&w, now)
		}
		o.retryAt = max(o.retryAt, w.retryAt)
		o.crossRetryAt = max(o.crossRetryAt, w.crossRetryAt)
	}
	o.penaltyAt = now.UnixNano()
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[k]
	if !ok {
		if len(vals) == 0 {
			return
		}
		t.evict(s)
	}
	if reset >= c.penaltyAt && c.penalty > 0 {
		c.penalty, c.penaltyAt = 0, 0 // forgiven on another worker
	}
	c.others = &o
	s.m[k] = c
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// clientSize is a client as shared; a worker before the cross-site counts
// sent clientSizeV1, read with none.
const (
	clientSizeV1 = 8 + 2*countsSize + 3*8
	clientSize   = clientSizeV1 + 2*countsSize + 8
)

const countsSize = 5*4 + 4*8

func encodeClient(c *client) []byte {
	b := make([]byte, 0, clientSize)
	b = binary.BigEndian.AppendUint64(b, uint64(c.minute))
	b = appendCounts(b, &c.cur)
	b = appendCounts(b, &c.prev)
	b = binary.BigEndian.AppendUint64(b, math.Float64bits(c.penalty))
	b = binary.BigEndian.AppendUint64(b, uint64(c.penaltyAt))
	b = binary.BigEndian.AppendUint64(b, uint64(c.retryAt))
	b = appendCounts(b, &c.cross.cur)
	b = appendCounts(b, &c.cross.prev)
	b = binary.BigEndian.AppendUint64(b, uint64(c.crossRetryAt))
	return b
}

func decodeClient(b []byte, c *client) bool {
	if len(b) != clientSize && len(b) != clientSizeV1 {
		return false
	}
	c.minute = int64(binary.BigEndian.Uint64(b))
	c.cross.minute = c.minute
	b = readCounts(b[8:], &c.cur)
	b = readCounts(b, &c.prev)
	c.penalty = math.Float64frombits(binary.BigEndian.Uint64(b))
	c.penaltyAt = int64(binary.BigEndian.Uint64(b[8:]))
	c.retryAt = int64(binary.BigEndian.Uint64(b[16:]))
	if rest := b[24:]; len(rest) == 2*countsSize+8 {
		rest = readCounts(readCounts(rest, &c.cross.cur), &c.cross.prev)
		c.crossRetryAt = int64(binary.BigEndian.Uint64(rest))
	}
	return !math.IsNaN(c.penalty) && !math.IsInf(c.penalty, 0) && c.penalty >= 0
}

func appendCounts(b []byte, c *counts) []byte {
	for _, n := range []uint32{c.requests, c.errors, c.notFound, c.cost, c.early} {
		b = binary.BigEndian.AppendUint32(b, n)
	}
	for _, w := range c.paths {
		b = binary.BigEndian.AppendUint64(b, w)
	}
	return b
}

func readCounts(b []byte, c *counts) []byte {
	for _, n := range []*uint32{&c.requests, &c.errors, &c.notFound, &c.cost, &c.early} {
		*n = binary.BigEndian.Uint32(b)
		b = b[4:]
	}
	for i := range c.paths {
		c.paths[i] = binary.BigEndian.Uint64(b)
		b = b[8:]
	}
	return b
}
