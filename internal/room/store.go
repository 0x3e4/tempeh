package room

import (
	"cmp"
	"context"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Memory keeps the queues in this worker's memory: each worker its own.
type Memory struct {
	mu       sync.Mutex
	tickets  map[string]int64
	served   map[string]int64
	seen     map[string]map[string]time.Time
	held     map[string]heldTicket
	admitted map[string]int64                // host+" "+minute: new visitors let in
	waiting  map[string]map[string]time.Time // host: tickets waiting by lot, by when their page last asked
	orders   map[string]string               // host: the orders of its pre-queues
	draws    map[string]string               // host+" "+start: the order drawn for the event's pre-queue
	swept    time.Time                       // when Forget last swept held and the hosts
	// last is when each host's queue was last used (Tickets, Served, Mark,
	// MarkWaiting): as Redis lets a queue's keys go sharedTTL after their
	// last use, it goes then here, or before when maxMemoryHosts are kept.
	// floor is where a queue made again starts counting: past every ticket
	// it gave before, so an old ticket goes void (its holder comes in again
	// as anyone) and never waits behind places nobody holds.
	last  map[string]time.Time
	floor int64
}

type heldTicket struct {
	n     int64
	until time.Time
}

// maxMemoryMembers bounds a host's members in memory, and the holds of all
// hosts; Forget drops the old ones every second (up to maxHeldSweep of
// the holds a time).
var maxMemoryMembers = 1_000_000 // a var for the tests

// maxMemoryHosts bounds the hosts whose queues memory keeps; full, a
// tenth goes (evict).
var maxMemoryHosts = 10_000 // a var for the tests

// memoryFresh is how lately a queue was used to be in use: one a worker
// moves is read every second.
const memoryFresh = 5 * time.Second

// maxHeldSweep bounds what one sweep of the holds looks at: a full map is
// swept over a few seconds, each piece a short hold of the lock.
const maxHeldSweep = 100_000

// NewMemory makes an empty store.
func NewMemory() *Memory {
	return &Memory{tickets: map[string]int64{}, served: map[string]int64{}, seen: map[string]map[string]time.Time{},
		held: map[string]heldTicket{}, last: map[string]time.Time{}}
}

// use notes host's queue used now, made at floor when it is new. Caller
// holds mu.
func (m *Memory) use(host string, now time.Time) {
	if _, ok := m.last[host]; !ok {
		if len(m.last) >= maxMemoryHosts {
			m.evict()
		}
		m.tickets[host], m.served[host] = max(m.tickets[host], m.floor), max(m.served[host], m.floor)
	}
	m.last[host] = now
}

// evict forgets a tenth of the hosts: those not in use first (memoryFresh),
// then those with the fewest waiting, the fewest seen, used longest ago.
// Names made up to fill memory, each with a visitor or two or a ticket
// left waiting, go before a room people wait in, which its worker reads
// every second. Caller holds mu.
func (m *Memory) evict() {
	type use struct {
		host          string
		fresh         bool
		waiting, seen int64
		last          time.Time
	}
	now := time.Now()
	all := make([]use, 0, len(m.last))
	for h, t := range m.last {
		all = append(all, use{h, now.Sub(t) < memoryFresh, max(m.tickets[h]-m.served[h], 0), int64(len(m.seen[h]) + len(m.waiting[h])), t})
	}
	n := max(len(all)/10, 1)
	slices.SortFunc(all, func(a, b use) int {
		if a.fresh != b.fresh {
			if a.fresh {
				return 1
			}
			return -1
		}
		if c := cmp.Compare(a.waiting, b.waiting); c != 0 {
			return c
		}
		if c := cmp.Compare(a.seen, b.seen); c != 0 {
			return c
		}
		return a.last.Compare(b.last)
	})
	for _, u := range all[:n] {
		m.forgetHost(u.host)
	}
}

// forgetHost drops host's queue, its counts raising floor. Caller holds mu.
func (m *Memory) forgetHost(host string) {
	m.floor = max(m.floor, m.tickets[host], m.served[host])
	delete(m.tickets, host)
	delete(m.served, host)
	delete(m.seen, host)
	delete(m.waiting, host)
	delete(m.orders, host)
	delete(m.last, host)
}

func (m *Memory) Tickets(_ context.Context, host string, n int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.use(host, time.Now())
	m.tickets[host] += n
	return m.tickets[host], nil
}

func (m *Memory) Served(_ context.Context, host string, n int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.use(host, time.Now())
	// Never past the tickets: a move that read them before the queue was
	// let go and made again at floor would void tickets not given yet.
	m.served[host] = min(m.served[host]+n, max(m.tickets[host], m.served[host]))
	return m.served[host], nil
}

func (m *Memory) Mark(_ context.Context, host string, at time.Time, members ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.use(host, time.Now())
	s := m.seen[host]
	if s == nil {
		s = map[string]time.Time{}
		m.seen[host] = s
	}
	for _, mb := range members {
		if len(s) < maxMemoryMembers || !s[mb].IsZero() {
			if at.After(s[mb]) { // seen later stays seen later, as ZADD GT has it
				s[mb] = at
			}
		}
	}
	return nil
}

func (m *Memory) Seen(_ context.Context, host, member string) (time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.seen[host][member]
	return t, ok, nil
}

func (m *Memory) Active(_ context.Context, host string, since time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, t := range m.seen[host] {
		if !t.Before(since) {
			n++
		}
	}
	return n, nil
}

func (m *Memory) Forget(_ context.Context, host string, before time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for mb, t := range m.seen[host] {
		if t.Before(before) {
			delete(m.seen[host], mb)
		}
	}
	for mb, t := range m.waiting[host] {
		if t.Before(before) {
			delete(m.waiting[host], mb)
		}
	}
	// The holds and the hosts are all hosts', swept once a second, not
	// once for each host: a worker moves every queue each second. A hold
	// past its time counts for nothing meanwhile (TicketOf).
	now := time.Now()
	if now.Sub(m.swept) < time.Second {
		return nil
	}
	m.swept = now
	for h, t := range m.last {
		if now.Sub(t) > sharedTTL {
			m.forgetHost(h)
		}
	}
	n := 0
	for k, h := range m.held {
		if now.After(h.until) {
			delete(m.held, k)
		}
		if n++; n >= maxHeldSweep {
			break // the next sweep starts elsewhere: Go's maps are walked from a random place
		}
	}
	return nil
}

func (m *Memory) TicketOf(_ context.Context, host, addr string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.held[host+" "+addr]
	if time.Now().After(h.until) {
		return 0, nil
	}
	return h.n, nil
}

func (m *Memory) Hold(_ context.Context, host, addr string, ticket int64, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := host + " " + addr
	if _, ok := m.held[k]; !ok && len(m.held) >= maxMemoryMembers {
		// Full: another hold goes, one at random, and this one is kept.
		// A full map is almost all the holds of whoever filled it, so the
		// one place an address holds stays; refusing it would let that
		// address in again and again as someone new (Forget drops the
		// expired ones every second).
		for other := range m.held {
			delete(m.held, other)
			break
		}
	}
	m.held[k] = heldTicket{ticket, time.Now().Add(ttl)}
	return nil
}

func (m *Memory) Lead(context.Context, string, time.Time) bool { return true }

// Cluster is what Shared needs of the workers' Redis (cluster.Cluster).
type Cluster interface {
	Get(ctx context.Context, name string) (string, error)
	PutFor(ctx context.Context, name, value string, ttl time.Duration) error
	Add(ctx context.Context, name string, n int64, ttl time.Duration) (int64, error)
	Mark(ctx context.Context, name string, ttl time.Duration, pairs ...any) error
	Marked(ctx context.Context, name string, since float64) (int64, error)
	Score(ctx context.Context, name, member string) (float64, bool, error)
	Unmark(ctx context.Context, name string, below float64) error
	Claim(ctx context.Context, name string, until time.Time) (bool, error)
	Pick(ctx context.Context, name string, n int64) ([]string, error)
	Drop(ctx context.Context, name string, members ...string) error
	PutNew(ctx context.Context, name, value string, ttl time.Duration) (string, error)
}

// Shared keeps one queue per host for every worker, in Redis: room:<host>:
// tickets and served (counters), active (members scored by when they were
// seen, in milliseconds), addr:<address> (the ticket it holds).
type Shared struct {
	c Cluster
}

// NewShared keeps the queues in c.
func NewShared(c Cluster) *Shared { return &Shared{c: c} }

// sharedTTL is how long a queue's keys outlive their last change.
const sharedTTL = 24 * time.Hour

func key(host, what string) string { return "room:" + host + ":" + what }

func ms(t time.Time) float64 { return float64(t.UnixMilli()) }

func (s *Shared) Tickets(ctx context.Context, host string, n int64) (int64, error) {
	return s.c.Add(ctx, key(host, "tickets"), n, sharedTTL)
}

func (s *Shared) Served(ctx context.Context, host string, n int64) (int64, error) {
	return s.c.Add(ctx, key(host, "served"), n, sharedTTL)
}

func (s *Shared) Mark(ctx context.Context, host string, at time.Time, members ...string) error {
	pairs := make([]any, 0, 2*len(members))
	for _, m := range members {
		pairs = append(pairs, ms(at), m)
	}
	return s.c.Mark(ctx, key(host, "active"), sharedTTL, pairs...)
}

func (s *Shared) Seen(ctx context.Context, host, member string) (time.Time, bool, error) {
	f, ok, err := s.c.Score(ctx, key(host, "active"), member)
	if err != nil || !ok {
		return time.Time{}, false, err
	}
	return time.UnixMilli(int64(f)), true, nil
}

func (s *Shared) Active(ctx context.Context, host string, since time.Time) (int64, error) {
	return s.c.Marked(ctx, key(host, "active"), ms(since))
}

func (s *Shared) Forget(ctx context.Context, host string, before time.Time) error {
	if err := s.c.Unmark(ctx, key(host, "waiting"), ms(before)); err != nil {
		return err
	}
	return s.c.Unmark(ctx, key(host, "active"), ms(before))
}

func (s *Shared) TicketOf(ctx context.Context, host, addr string) (int64, error) {
	v, err := s.c.Get(ctx, key(host, "addr:"+addr))
	if err != nil || v == "" {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, nil // not ours to read: as none
	}
	return n, nil
}

func (s *Shared) Hold(ctx context.Context, host, addr string, ticket int64, ttl time.Duration) error {
	return s.c.PutFor(ctx, key(host, "addr:"+addr), strconv.FormatInt(ticket, 10), ttl)
}

// Lead: one worker a second, the first to claim it.
func (s *Shared) Lead(ctx context.Context, host string, now time.Time) bool {
	ok, err := s.c.Claim(ctx, key(host, "lead:"+strconv.FormatInt(now.Unix(), 10)), now.Add(5*time.Second))
	return err == nil && ok
}

// newKeep is how long a minute's count of new visitors is kept: the
// minute itself and the one after, which weighs it in.
const newKeep = 3 * time.Minute

func (m *Memory) Admitted(_ context.Context, host string, minute, n int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.admitted == nil {
		m.admitted = map[string]int64{}
	}
	k := host + " " + strconv.FormatInt(minute, 10)
	if n != 0 {
		// The minutes before the last two are of no use: they go with the
		// first count of a new one.
		if _, ok := m.admitted[k]; !ok {
			for old := range m.admitted {
				if mm, err := strconv.ParseInt(old[strings.LastIndexByte(old, ' ')+1:], 10, 64); err == nil && mm < minute-1 {
					delete(m.admitted, old)
				}
			}
		}
		m.admitted[k] += n
	}
	return m.admitted[k], nil
}

func (s *Shared) Admitted(ctx context.Context, host string, minute, n int64) (int64, error) {
	k := key(host, "new:"+strconv.FormatInt(minute, 10))
	if n == 0 { // read only: no write for it
		v, err := s.c.Get(ctx, k)
		if err != nil || v == "" {
			return 0, err
		}
		c, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return 0, nil // not ours to read: as none
		}
		return c, nil
	}
	return s.c.Add(ctx, k, n, newKeep)
}

func (m *Memory) MarkWaiting(_ context.Context, host string, at time.Time, member string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.use(host, time.Now())
	if m.waiting == nil {
		m.waiting = map[string]map[string]time.Time{}
	}
	w := m.waiting[host]
	if w == nil {
		w = map[string]time.Time{}
		m.waiting[host] = w
	}
	if len(w) < maxMemoryMembers || !w[member].IsZero() {
		w[member] = at
	}
	return nil
}

func (m *Memory) Waiting(_ context.Context, host string, since time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, t := range m.waiting[host] {
		if !t.Before(since) {
			n++
		}
	}
	return n, nil
}

func (m *Memory) Pick(_ context.Context, host string, since time.Time, n int64) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var all []string
	for mb, t := range m.waiting[host] {
		if t.Before(since) {
			delete(m.waiting[host], mb) // its page stopped asking: it draws no more
			continue
		}
		all = append(all, mb)
	}
	rand.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	return all[:min(int64(len(all)), max(n, 0))], nil
}

func (m *Memory) Unwait(_ context.Context, host string, members ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, mb := range members {
		delete(m.waiting[host], mb)
	}
	return nil
}

func (s *Shared) MarkWaiting(ctx context.Context, host string, at time.Time, member string) error {
	return s.c.Mark(ctx, key(host, "waiting"), sharedTTL, ms(at), member)
}

func (s *Shared) Waiting(ctx context.Context, host string, since time.Time) (int64, error) {
	return s.c.Marked(ctx, key(host, "waiting"), ms(since))
}

// Pick drops the waiting whose page stopped asking, then draws n of the
// rest at random (ZRANDMEMBER).
func (s *Shared) Pick(ctx context.Context, host string, since time.Time, n int64) ([]string, error) {
	if err := s.c.Unmark(ctx, key(host, "waiting"), ms(since)); err != nil {
		return nil, err
	}
	return s.c.Pick(ctx, key(host, "waiting"), n)
}

func (s *Shared) Unwait(ctx context.Context, host string, members ...string) error {
	return s.c.Drop(ctx, key(host, "waiting"), members...)
}

func (m *Memory) Orders(_ context.Context, host string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.orders[host], nil
}

func (m *Memory) Keep(_ context.Context, host, orders string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.orders == nil {
		m.orders = map[string]string{}
	}
	if _, ok := m.orders[host]; !ok && len(m.orders) >= maxMemoryOrders {
		clear(m.orders) // hosts of long ago: the queues hold theirs (loadOrders)
	}
	m.orders[host] = orders
	return nil
}

func (m *Memory) Draw(_ context.Context, host string, start int64, order string, _ time.Duration) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.draws == nil {
		m.draws = map[string]string{}
	}
	k := host + " " + strconv.FormatInt(start, 10)
	if kept, ok := m.draws[k]; ok {
		return kept, nil
	}
	if len(m.draws) >= maxMemoryOrders {
		clear(m.draws) // events of long ago: a worker without Redis keeps a few
	}
	m.draws[k] = order
	return order, nil
}

// maxMemoryOrders bounds the hosts and draws whose orders memory keeps.
const maxMemoryOrders = 1000

// Orders and Keep: room:<host>:orders.
func (s *Shared) Orders(ctx context.Context, host string) (string, error) {
	return s.c.Get(ctx, key(host, "orders"))
}

func (s *Shared) Keep(ctx context.Context, host, orders string, ttl time.Duration) error {
	return s.c.PutFor(ctx, key(host, "orders"), orders, max(ttl, time.Minute))
}

// Draw: SET NX GET of room:<host>:draw:<start>, so the first worker's
// order is every worker's.
func (s *Shared) Draw(ctx context.Context, host string, start int64, order string, ttl time.Duration) (string, error) {
	return s.c.PutNew(ctx, key(host, "draw:"+strconv.FormatInt(start, 10)), order, max(ttl, time.Minute))
}
