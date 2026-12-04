package room

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Event is a waiting room set for a time: a launch, a sale. From Start
// less Prequeue to End the host's room is open, whatever else is set, and
// takes the event's own numbers where it has them. Before Start nobody new
// comes in: those who come take tickets and wait for it (the pre-queue).
// With Shuffle, the order of the tickets taken before Start is drawn by
// lot at Start, so coming first is no head start; those who come after
// Start come after them, in turn.
type Event struct {
	Name       string
	Start, End time.Time
	Prequeue   time.Duration
	Shuffle    bool
	// The event's own numbers: 0 (Queue "") takes the host's; NewPerMin -1
	// is no bound.
	Active, NewPerMin int
	Queue             string
}

// Opens is when the event opens the room: Start less Prequeue.
func (e Event) Opens() time.Time { return e.Start.Add(-e.Prequeue) }

// On reports whether the event holds the room open at now.
func (e Event) On(now time.Time) bool { return !now.Before(e.Opens()) && now.Before(e.End) }

// drawKeep is how long the orders drawn outlive their event in the store:
// tickets of the pre-queue still waiting after it, in a room open by other
// means, keep the places they were given.
const drawKeep = 24 * time.Hour

// at applies the events of o to it at now: the one on then, with its
// numbers, and, once it started with Shuffle, as the one whose pre-queue's
// order is drawn.
func (o Options) at(now time.Time) Options {
	o.event, o.drawn = nil, nil
	for i := range o.Events {
		if e := &o.Events[i]; e.On(now) {
			o.event = e
			break
		}
	}
	if e := o.event; e != nil {
		if e.Active > 0 {
			o.Active = e.Active
		}
		switch {
		case e.NewPerMin < 0:
			o.NewPerMin = 0
		case e.NewPerMin > 0:
			o.NewPerMin = e.NewPerMin
		}
		if e.Queue != "" {
			o.Queue = e.Queue
		}
	}
	// By lot there is no order to draw: places are drawn among all who wait.
	if e := o.event; e != nil && e.Shuffle && !now.Before(e.Start) && o.Queue != QueueRandom {
		o.drawn = e
	}
	return o
}

// prequeue reports whether o's event holds its pre-queue at now: open,
// and nobody new let in until Start.
func (o Options) prequeue(now time.Time) bool { return o.event != nil && now.Before(o.event.Start) }

// Scheduled reports whether an event holds host's room open at now.
func (r *Room) Scheduled(host string, now time.Time) bool {
	return r.opt(host, now).event != nil
}

// order is the order of a pre-queue, drawn at its event's start: the
// tickets after served and up to tickets, as they stood then, in an order
// seed gives.
type order struct {
	start           int64 // the event's Start, Unix seconds
	served, tickets int64
	seed            uint64
}

func (d order) String() string {
	return fmt.Sprintf("%d %d %d %d", d.start, d.served, d.tickets, d.seed)
}

func parseOrder(s string) (order, bool) {
	f := strings.Fields(s)
	if len(f) != 4 {
		return order{}, false
	}
	var d order
	var err [4]error
	d.start, err[0] = strconv.ParseInt(f[0], 10, 64)
	d.served, err[1] = strconv.ParseInt(f[1], 10, 64)
	d.tickets, err[2] = strconv.ParseInt(f[2], 10, 64)
	d.seed, err[3] = strconv.ParseUint(f[3], 10, 64)
	for _, e := range err {
		if e != nil {
			return order{}, false
		}
	}
	if d.served < 0 || d.tickets < d.served {
		return order{}, false
	}
	return d, true
}

// place is ticket n's place in the queue: its number, but for one of the
// pre-queue drawn, its place in the draw.
func (d *order) place(n int64) int64 {
	if d == nil || n <= d.served || n > d.tickets {
		return n
	}
	return d.served + 1 + permute(d.seed, d.tickets-d.served, n-d.served-1)
}

// ticketAt is the ticket at place p: place's inverse.
func (d *order) ticketAt(p int64) int64 {
	if d == nil || p <= d.served || p > d.tickets {
		return p
	}
	return d.served + 1 + unpermute(d.seed, d.tickets-d.served, p-d.served-1)
}

// orders are the orders drawn for a host's pre-queues, each over tickets
// of its own: one drawn later starts after those of the others. An order
// counts until its tickets are all let in, whatever became of its event
// since (moved, taken out, its Shuffle off): the places it gave are the
// ones the queue lets in by. Workers keep them in the store and each keeps
// those it knows, so one the store lost is put back by any.
type orders []order

// Bounds of the orders a host keeps, and of the value they are kept as.
const (
	maxOrders    = 16
	maxOrdersLen = 4096
)

func (os orders) String() string {
	s := make([]string, len(os))
	for i, d := range os {
		s[i] = d.String()
	}
	return strings.Join(s, ";")
}

// parseOrders reads orders as String wrote them; false for anything else.
func parseOrders(s string) (orders, bool) {
	if s == "" {
		return nil, true
	}
	if len(s) > maxOrdersLen {
		return nil, false
	}
	parts := strings.SplitN(s, ";", maxOrders+1)
	if len(parts) > maxOrders {
		return nil, false
	}
	os := make(orders, 0, len(parts))
	for _, p := range parts {
		d, ok := parseOrder(p)
		if !ok || !os.fits(d) {
			return nil, false
		}
		os = append(os, d)
	}
	return os, true
}

// overlaps reports whether d and e are over a ticket both (one over none,
// as one going in turn, overlaps nothing).
func (d order) overlaps(e order) bool {
	return d.served < d.tickets && e.served < e.tickets && d.served < e.tickets && e.served < d.tickets
}

// fits reports whether d may join os: of another event, over tickets of
// its own.
func (os orders) fits(d order) bool {
	for _, e := range os {
		if e.start == d.start || e.overlaps(d) {
			return false
		}
	}
	return true
}

// with is os and those of more it lacks that fit.
func (os orders) with(more ...order) orders {
	out := slices.Clone(os)
	for _, d := range more {
		if out.fits(d) {
			out = append(out, d)
		}
	}
	return out
}

// lacks reports whether os has an order that in does not.
func (os orders) lacks(in orders) bool {
	for _, d := range os {
		if !in.has(d.start) {
			return true
		}
	}
	return false
}

// has reports whether the order of the event starting at start was drawn.
func (os orders) has(start int64) bool {
	for _, d := range os {
		if d.start == start {
			return true
		}
	}
	return false
}

// of is the order over ticket (or place) n, if any.
func (os orders) of(n int64) *order {
	for i := range os {
		if n > os[i].served && n <= os[i].tickets {
			return &os[i]
		}
	}
	return nil
}

// place is ticket n's place in the queue; ticketAt the ticket at place p.
// An order keeps its places among its own tickets.
func (os orders) place(n int64) int64    { return os.of(n).place(n) }
func (os orders) ticketAt(p int64) int64 { return os.of(p).ticketAt(p) }

// last is the last ticket an order is over (0: none).
func (os orders) last() int64 {
	var last int64
	for _, d := range os {
		last = max(last, d.tickets)
	}
	return last
}

// left is os without the orders all of whose tickets went in, but the one
// of the event starting at keep (0: none), which is drawn once only; and at
// most maxOrders, the latest.
func (os orders) left(served, keep int64) orders {
	var out orders
	for _, d := range os {
		if d.tickets > served || keep != 0 && d.start == keep {
			out = append(out, d)
		}
	}
	if len(out) > maxOrders {
		slices.SortFunc(out, func(a, b order) int { return cmp.Compare(a.tickets, b.tickets) })
		out = out[len(out)-maxOrders:]
	}
	return out
}

func newSeed() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

// permute is x's place in a permutation of [0, n) that seed picks: a
// Feistel network over the smallest even number of bits that holds n,
// walking the cycle until the result falls within n. seed is drawn at
// random and kept by the workers only, so the order is not to be guessed
// before it is drawn; once drawn it is fixed, and knowing it gives no
// ticket a better place.
func permute(seed uint64, n, x int64) int64 {
	if n <= 1 {
		return 0
	}
	half := halfBits(n)
	v := uint64(x)
	for {
		v = feistel(seed, half, v)
		if v < uint64(n) {
			return int64(v)
		}
	}
}

// unpermute is permute's inverse.
func unpermute(seed uint64, n, y int64) int64 {
	if n <= 1 {
		return 0
	}
	half := halfBits(n)
	v := uint64(y)
	for {
		v = unfeistel(seed, half, v)
		if v < uint64(n) {
			return int64(v)
		}
	}
}

// halfBits is half the even number of bits that holds n values.
func halfBits(n int64) uint {
	b := uint(bits.Len64(uint64(n - 1)))
	return max((b+1)/2, 1)
}

const feistelRounds = 4

func feistel(seed uint64, half uint, v uint64) uint64 {
	mask := uint64(1)<<half - 1
	l, r := v>>half&mask, v&mask
	for i := range uint64(feistelRounds) {
		l, r = r, l^round(seed, i, r)&mask
	}
	return l<<half | r
}

func unfeistel(seed uint64, half uint, v uint64) uint64 {
	mask := uint64(1)<<half - 1
	l, r := v>>half&mask, v&mask
	for i := uint64(feistelRounds); i > 0; i-- {
		l, r = r^round(seed, i-1, l)&mask, l
	}
	return l<<half | r
}

// round mixes a half with the seed and the round (splitmix64's finalizer).
func round(seed, i, x uint64) uint64 {
	z := seed + (i+1)*0x9e3779b97f4a7c15 + x*0xbf58476d1ce4e5b9
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

// drawTries is how many times running a worker tries to draw an order the
// store keeps before its pre-queue goes in in turn: a queue let in by an
// order no worker can keep would not move at all.
const drawTries = 10

// loadOrders reads host's orders, served being as read just before, with
// those this worker knows and the store lacks put back; and once o's event
// started with Shuffle, makes sure its pre-queue's order is among them: the
// first worker to find it missing draws it, over the tickets after served
// and after those of every other order, and every other worker takes that
// one. ok false: the orders could not be read, and q's stay. Caller holds
// no lock.
func (r *Room) loadOrders(ctx context.Context, host string, q *queue, o Options, served, tickets int64, now time.Time) (orders, bool) {
	s, err := r.store.Orders(ctx, host)
	if err != nil {
		r.Failed.Add(1)
		return nil, false
	}
	stored, ok := parseOrders(s)
	if !ok {
		r.Failed.Add(1) // not tempeh's: as none
	}
	var start int64
	if o.drawn != nil {
		start = o.drawn.Start.Unix()
	}
	r.mu.Lock()
	os := stored.with(q.orders...).left(served, start)
	r.mu.Unlock()
	ttl := drawKeep
	if o.event != nil {
		ttl = max(ttl, o.event.End.Add(drawKeep).Sub(now))
	}
	if o.drawn != nil && !os.has(start) {
		base := max(served, os.last())
		mine := order{start: start, served: base, tickets: max(tickets, base), seed: newSeed()}
		kept, err := r.store.Draw(ctx, host, start, mine.String(), ttl)
		d, ok := parseOrder(kept)
		r.mu.Lock()
		if q.drawFailStart != start {
			q.drawFailStart, q.drawFails = start, 0
		}
		switch {
		case err == nil && ok && d.start == start:
			// The first drawn for start, by this worker or another; drawn
			// again (its event moved back), its tickets went in long since,
			// or it holds those it held.
			q.drawFails = 0
			if !os.fits(d) {
				d = order{start: start, served: base, tickets: base}
			}
		case err != nil && q.drawFails+1 < drawTries:
			q.drawFails++
			r.mu.Unlock()
			r.Failed.Add(1)
			return os, true // drawn on the next read; meanwhile none goes in
		default:
			// One kept that is none (every worker reads the same), or none
			// kept for a while: the pre-queue goes in in turn rather than
			// not at all.
			q.drawFails = 0
			r.Failed.Add(1)
			d = order{start: start, served: base, tickets: base}
		}
		r.mu.Unlock()
		os = append(os, d)
	}
	if os.lacks(stored) {
		// One drawn now, or one the store lost: for every worker.
		if err := r.store.Keep(ctx, host, os.String(), ttl); err != nil {
			r.Failed.Add(1)
		}
	}
	return os, true
}
