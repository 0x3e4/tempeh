// Package room is the waiting room: when a host is to take no more
// visitors than it can serve, those over it wait their turn on a page of
// tempeh's, in the order they came, instead of all getting slow pages or
// errors from an upstream under too much load.
//
// A visitor inside keeps its place while it is active: a request within
// Idle. Those who come while the host is full get a ticket, a number in
// the host's queue. Every second one worker lets in as many tickets as
// places came free; a place let in is held for a while for its visitor,
// and freed if it never comes (the waiting page asks again every Poll, so
// one who left does not come). An address gets one ticket, so a client
// cannot push the others back with many.
//
// With cluster.redis every worker keeps one queue per host; without, each
// worker keeps its own.
package room

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Options are a host's room.
type Options struct {
	Active int           // visitors inside at once
	Idle   time.Duration // a visitor without a request this long has left
	// JSON: a client that asks for JSON (an app, a page's own script) waits
	// as a browser does, with a ticket, and is told where it stands in JSON
	// (the edge answers it); else it is turned away while others wait.
	JSON bool
	// Queue is how those who wait get in: QueueFIFO ("", in the order they
	// came), QueueRandom (by lot among those waiting, whenever they came) or
	// QueueReject (no queue: a page that says to come back later).
	Queue string
	// NewPerMin bounds the visitors let in over the last minute, new and
	// from the queue together, so an upstream that just came up, or a
	// launch, is not given every place at once; 0 for no bound.
	NewPerMin int
	// Events are the host's rooms set for a time (Event).
	Events []Event

	// event is the event on now, its numbers applied; drawn the one whose
	// pre-queue's order counts (at).
	event, drawn *Event
}

// Event is the event that holds the room open now, if one does.
func (o Options) Event() (Event, bool) {
	if o.event == nil {
		return Event{}, false
	}
	return *o.event, true
}

// How a room lets those who wait in (Options.Queue).
const (
	QueueFIFO   = "fifo"
	QueueRandom = "random"
	QueueReject = "reject"
)

const (
	// Poll is how often the waiting page asks again.
	Poll = 15 * time.Second
	// hold is how long a place let in waits for its visitor.
	hold = 45 * time.Second
	// touchEvery bounds how often a visitor's activity is written down.
	touchEvery = 30 * time.Second
	// rateWindow is how far back the pace of the queue is measured, for the
	// estimate of the wait.
	rateWindow = 5 * time.Minute
	maxTouched = 200_000
	maxHosts   = 1000
)

// Store keeps the hosts' queues: this worker's memory, or Redis for all.
type Store interface {
	// Tickets adds n to the tickets handed out for host and returns how
	// many there are (n 0 reads); Served the same for the tickets let in.
	Tickets(ctx context.Context, host string, n int64) (int64, error)
	Served(ctx context.Context, host string, n int64) (int64, error)
	// Mark notes members as seen at at; Seen is when member was last.
	Mark(ctx context.Context, host string, at time.Time, members ...string) error
	Seen(ctx context.Context, host, member string) (time.Time, bool, error)
	// Active counts the members seen since since; Forget drops those
	// seen before before.
	Active(ctx context.Context, host string, since time.Time) (int64, error)
	Forget(ctx context.Context, host string, before time.Time) error
	// TicketOf is the ticket an address holds for host, 0 for none; Hold
	// keeps it.
	TicketOf(ctx context.Context, host, addr string) (int64, error)
	Hold(ctx context.Context, host, addr string, ticket int64, ttl time.Duration) error
	// Lead reports whether this worker moves host's queue this second.
	Lead(ctx context.Context, host string, now time.Time) bool
	// Admitted adds n to the visitors let in on host in minute (Unix
	// minutes) and returns how many there are (n 0 reads).
	Admitted(ctx context.Context, host string, minute, n int64) (int64, error)
	// MarkWaiting notes that a ticket waiting by lot asked at at; Waiting
	// counts those that asked since since, and forgets those before.
	MarkWaiting(ctx context.Context, host string, at time.Time, member string) error
	Waiting(ctx context.Context, host string, since time.Time) (int64, error)
	// Pick draws up to n of those waiting since since at random, and drops
	// those before; Unwait takes members out of the waiting.
	Pick(ctx context.Context, host string, since time.Time, n int64) ([]string, error)
	Unwait(ctx context.Context, host string, members ...string) error
	// Orders is the orders drawn for host's pre-queues ("": none), Keep
	// keeps them, for ttl. Draw keeps the order drawn for the pre-queue of
	// the event that starts at start (Unix seconds), for ttl, unless one
	// was kept already: it returns the one kept, so every worker takes the
	// first.
	Orders(ctx context.Context, host string) (string, error)
	Keep(ctx context.Context, host, orders string, ttl time.Duration) error
	Draw(ctx context.Context, host string, start int64, order string, ttl time.Duration) (string, error)
}

// A room is known by its key: its host's name, or for one of a host's
// rooms of their own, host/name (KeyOf). The queue, its store keys and the
// passes are the key's.

// KeyOf is the key of the room named name at host; host's own with no
// name.
func KeyOf(host, name string) string {
	if name == "" {
		return host
	}
	return host + "/" + name
}

// SplitKey is KeyOf's inverse.
func SplitKey(key string) (host, name string) {
	host, name, _ = strings.Cut(key, "/")
	return host, name
}

// Pass is what a visitor holds, in its cookie: a place inside, or a
// ticket.
type Pass struct {
	Inside bool  // let in: N names its place
	Ticket bool  // N is a ticket number (also once let in)
	N      int64 // the place's number, or the ticket's
}

func (p Pass) member() string {
	if p.Ticket {
		return "t" + strconv.FormatInt(p.N, 10)
	}
	return "a" + strconv.FormatInt(p.N, 10)
}

// Verdict is what the room says of a request.
type Verdict struct {
	In bool // let it through
	// Admitted: let in just now, the first request of a place: straight
	// in, or a ticket whose turn came (not one inside already, nor one let
	// in again by an old cookie).
	Admitted bool
	Pass     *Pass // what the visitor holds now, to set (nil: as it was)
	Ticket   int64 // waiting: its ticket
	Ahead    int64 // waiting: the tickets before it
	// Wait estimates how long it waits yet, 0 when the queue has not moved
	// lately to tell.
	Wait time.Duration
	// Full: no place for one without a pass, and others wait: a client
	// that is no browser gets 503.
	Full bool
	// Lot: it waits by lot (QueueRandom): Ahead means nothing, Waiting is
	// how many draw with it. Rejected: no place and no queue (QueueReject).
	Lot      bool
	Waiting  int64
	Rejected bool
	// Starts: it waits in an event's pre-queue (Event), and nobody comes
	// in before Starts; Shuffle: the order of the pre-queue is drawn then,
	// so Ahead means nothing yet, and Waiting is how many wait for it.
	Starts  time.Time
	Shuffle bool
	// void: the ticket asked with is no longer good (ticket); not an answer.
	void bool
}

// Status is a host's room as this worker last read it.
type Status struct {
	Host string `json:"host"`
	// Room: one of the host's rooms of their own (waiting_room.rooms); ""
	// the host's.
	Room     string  `json:"room,omitempty"`
	Active   int64   `json:"active"`   // visitors inside
	Capacity int     `json:"capacity"` // Options.Active
	Waiting  int64   `json:"waiting"`  // tickets not let in yet
	PerMin   float64 `json:"per_min"`  // tickets let in a minute, lately
	// NewPerMin is Options.NewPerMin (0: no bound); NewLastMin the visitors
	// let in over the last minute, as it counts them.
	NewPerMin  int   `json:"new_per_min,omitempty"`
	NewLastMin int64 `json:"new_last_min,omitempty"`
	// Queue is Options.Queue: "" (fifo), random or reject; waiting by lot,
	// Waiting counts those whose page asked lately.
	Queue string `json:"queue,omitempty"`
	// Event is the event that holds the room open, if one does; Prequeue
	// whether it holds its pre-queue now.
	Event    *EventStatus `json:"event,omitempty"`
	Prequeue bool         `json:"prequeue,omitempty"`
	Read     time.Time    `json:"read"`
}

// EventStatus is an event as Status tells it.
type EventStatus struct {
	Name    string    `json:"name"`
	Opens   time.Time `json:"opens"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Shuffle bool      `json:"shuffle,omitempty"`
}

type point struct {
	at     time.Time
	served int64
}

// queue is one host's queue as this worker knows it.
type queue struct {
	active, tickets, served int64
	read                    time.Time
	admitted                int64 // let in by this worker since read
	// newCur and newPrev are the visitors let in this minute and the one
	// before, as read at read in minute newMinute; newLocal those this
	// worker let in since.
	newCur, newPrev, newMinute, newLocal int64
	// waiters are the tickets waiting by lot whose page asked lately.
	waiters int64
	// orders are the orders drawn for pre-queues not all let in yet, as
	// read with served; drawFails counts the draws for the event starting
	// at drawFailStart this worker failed to keep in a row.
	orders        orders
	drawFails     int
	drawFailStart int64
	history       []point
	visited       time.Time
}

// Room keeps the waiting rooms of the hosts that have one on.
type Room struct {
	store   Store
	options atomic.Pointer[func(host string) Options]

	mu      sync.Mutex
	queues  map[string]*queue
	touched map[string]time.Time // host+" "+member: written down by this worker at
	pruned  time.Time            // when touched last lost what is too old to use

	// Failed counts what the store did not answer: the room lets the
	// request through then, rather than keep everyone out.
	Failed atomic.Uint64
}

// New makes the rooms; options gives a host's.
func New(store Store, options func(host string) Options) *Room {
	r := &Room{store: store, queues: map[string]*queue{}, touched: map[string]time.Time{}}
	r.Configure(options)
	return r
}

// Configure takes the hosts' options anew (a reload).
func (r *Room) Configure(options func(host string) Options) { r.options.Store(&options) }

// For is host's room as it is set at now, its defaults filled in and the
// event on then applied.
func (r *Room) For(host string, now time.Time) Options { return r.opt(host, now) }

func (r *Room) opt(host string, now time.Time) Options {
	o := (*r.options.Load())(host)
	if o.Idle <= 0 {
		o.Idle = 5 * time.Minute
	}
	o = o.at(now)
	if o.Active <= 0 {
		o.Active = 1
	}
	return o
}

// Visit says whether a request to host gets through: pass is what its
// visitor holds (nil: nothing, or nothing that holds), addr its address
// as one ticket is kept for (a network for IPv6), browser whether it is a
// browser that can wait on a page.
func (r *Room) Visit(ctx context.Context, host string, pass *Pass, addr string, browser bool, now time.Time) Verdict {
	o := r.opt(host, now)
	q := r.queue(ctx, host, now)
	if pass != nil && pass.Inside {
		if ok, err := r.still(ctx, host, *pass, o, now); err != nil {
			return r.failed()
		} else if ok {
			return Verdict{In: true}
		}
		pass = nil // its place went: it comes in again as anyone
	}
	if pass != nil && pass.Ticket {
		if v := r.ticket(ctx, host, q, pass.N, false, o, now); !v.void {
			return v
		}
		pass = nil // its ticket went void: it comes in again as anyone
	}
	pre := o.prequeue(now)
	if !browser {
		if pre {
			// Nobody new before the event starts, a script neither.
			return Verdict{Full: true, Wait: o.event.Start.Sub(now), Starts: o.event.Start}
		}
		if r.free(q, o) {
			return Verdict{In: true} // no place taken: it holds no cookie to keep one by
		}
		return Verdict{Full: true, Wait: r.wait(host, 0)}
	}
	if t, err := r.store.TicketOf(ctx, host, addr); err != nil {
		return r.failed()
	} else if t > 0 {
		if v := r.ticket(ctx, host, q, t, true, o, now); !v.void {
			return v
		}
	}
	// One place an address, as one ticket: a browser that comes again
	// without its cookie gets the place its address holds, while it is
	// still in use, not another. Else anyone could take every place.
	if addr != "" {
		if n, err := r.store.TicketOf(ctx, host, placeOf(addr)); err != nil {
			return r.failed()
		} else if n > 0 {
			p := Pass{Inside: true, N: n}
			if ok, err := r.still(ctx, host, p, o, now); err != nil {
				return r.failed()
			} else if ok {
				return Verdict{In: true, Pass: &p}
			}
		}
	}
	in := !pre && r.reserve(q, o, now)
	if in && o.NewPerMin > 0 {
		var err error
		if in, err = r.counted(ctx, host, q, o, now); err != nil {
			return r.failed()
		}
	}
	if in {
		p := Pass{Inside: true, N: randomN()}
		if err := r.store.Mark(ctx, host, now, p.member()); err != nil {
			return r.failed()
		}
		if addr != "" {
			if err := r.store.Hold(ctx, host, placeOf(addr), p.N, 24*time.Hour); err != nil {
				return r.failed()
			}
		}
		r.mu.Lock()
		r.touch(host+" "+p.member(), now)
		r.mu.Unlock()
		return Verdict{In: true, Pass: &p, Admitted: true}
	}
	if o.Queue == QueueReject && !pre {
		// No queue: come back later. Those holding a ticket from before
		// still get in in turn, those of an event's pre-queue too.
		return Verdict{Full: true, Rejected: true, Wait: rejectWait}
	}
	n, err := r.store.Tickets(ctx, host, 1)
	if err != nil {
		return r.failed()
	}
	if err := r.store.Hold(ctx, host, addr, n, 24*time.Hour); err != nil {
		return r.failed()
	}
	r.mu.Lock()
	q.tickets = max(q.tickets, n)
	r.mu.Unlock()
	v := r.ticket(ctx, host, q, n, true, o, now)
	return v
}

// ticket is a visitor with ticket n: in once the queue reached it, else
// waiting. given: the ticket is new to its cookie. q is the host's queue as
// Visit took it: one let go from r.queues meanwhile is read all the same.
func (r *Room) ticket(ctx context.Context, host string, q *queue, n int64, given bool, o Options, now time.Time) Verdict {
	r.mu.Lock()
	served, tickets, ord := q.served, q.tickets, q.orders
	r.mu.Unlock()
	// Once an event with Shuffle started, its pre-queue goes in the order
	// drawn: until this worker has it, a ticket not let in yet waits.
	drawing := o.drawn != nil && !ord.has(o.drawn.Start.Unix())
	if ord.place(n) <= served {
		// Its turn came: in, while the place held for it is (move), or it
		// is in use. A turn it missed, or a queue counted as empty (move)
		// while it was away, leaves the ticket void: its holder comes in
		// again as anyone, and no old ticket gets in past the room.
		p := Pass{Inside: true, Ticket: true, N: n}
		seen, ok, err := r.store.Seen(ctx, host, p.member())
		if err != nil {
			return r.failed()
		}
		if ok && now.Sub(seen) <= o.Idle {
			if err := r.store.Mark(ctx, host, now, p.member()); err != nil {
				return r.failed()
			}
			_ = r.store.Unwait(ctx, host, p.member())
			r.mu.Lock()
			r.touch(host+" "+p.member(), now)
			r.mu.Unlock()
			return Verdict{In: true, Pass: &p, Admitted: held(seen, o, now)}
		}
		// Unless the order its place may be in is still being drawn: then
		// it waits for it rather than going void.
		if !drawing {
			return Verdict{void: true}
		}
	}
	if o.Queue == QueueRandom {
		return r.draw(ctx, host, q, n, given, o, now)
	}
	// Still waiting: its page asks, so the queue is not empty (move).
	if err := r.store.MarkWaiting(ctx, host, now, Pass{Ticket: true, N: n}.member()); err != nil {
		return r.failed()
	}
	v := Verdict{Ticket: n, Ahead: max(ord.place(n)-served-1, 0), Full: true}
	v.Wait = r.wait(host, v.Ahead+1)
	switch e := o.event; {
	case o.prequeue(now):
		// Nobody goes in before the event: about the time until it starts,
		// and with Shuffle, no place yet but how many wait for the draw.
		v.Starts, v.Wait = e.Start, e.Start.Sub(now)
		if v.Shuffle = e.Shuffle; v.Shuffle {
			v.Ahead, v.Waiting = 0, max(tickets-served, 1)
		}
	case drawing:
		v.Starts, v.Shuffle, v.Ahead, v.Waiting, v.Wait = o.drawn.Start, true, 0, max(tickets-served, 1), 0
	}
	if given {
		v.Pass = &Pass{Ticket: true, N: n}
	}
	return v
}

// rejectWait is when a visitor turned away (QueueReject) is told to come
// back.
const rejectWait = 2 * time.Minute

// draw is a visitor with ticket n waiting by lot (QueueRandom). The lot is
// drawn by the worker that leads each second (pick): it takes as many of
// those whose page asked lately as places came free, each with the same
// chance whenever it came, and holds their places for them. Asking more
// often wins nothing: it only keeps the ticket among those that draw.
func (r *Room) draw(ctx context.Context, host string, q *queue, n int64, given bool, o Options, now time.Time) Verdict {
	p := Pass{Inside: true, Ticket: true, N: n}
	// Among those who draw first, then whether it was drawn: the leader
	// holds a place (Mark) before it takes the drawn out of the draw
	// (Unwait), so one drawn meanwhile is found drawn here, and taken out.
	if err := r.store.MarkWaiting(ctx, host, now, p.member()); err != nil {
		return r.failed()
	}
	// Drawn, or inside already (a cookie lost, another browser of the
	// address): its place, while it is held or in use.
	if seen, ok, err := r.store.Seen(ctx, host, p.member()); err != nil {
		return r.failed()
	} else if ok && now.Sub(seen) <= o.Idle {
		if err := r.store.Unwait(ctx, host, p.member()); err != nil {
			return r.failed()
		}
		if err := r.store.Mark(ctx, host, now, p.member()); err != nil {
			return r.failed()
		}
		r.mu.Lock()
		r.touch(host+" "+p.member(), now)
		r.mu.Unlock()
		return Verdict{In: true, Pass: &p, Admitted: held(seen, o, now)}
	}
	r.mu.Lock()
	waiting := max(q.waiters, 1)
	r.mu.Unlock()
	v := Verdict{Ticket: n, Full: true, Lot: true, Waiting: waiting}
	if o.prequeue(now) {
		// The lot is drawn from the event's start: those who came before
		// it draw with the same chance as one another.
		v.Starts, v.Wait = o.event.Start, o.event.Start.Sub(now)
	}
	if given {
		v.Pass = &Pass{Ticket: true, N: n}
	}
	return v
}

// still says whether a visitor inside keeps its place, and notes that it
// is active: from this worker's memory while it wrote it down lately.
func (r *Room) still(ctx context.Context, host string, p Pass, o Options, now time.Time) (bool, error) {
	key := host + " " + p.member()
	r.mu.Lock()
	t, ok := r.touched[key]
	r.mu.Unlock()
	if ok && now.Sub(t) < touchEvery {
		return true, nil
	}
	seen, ok, err := r.store.Seen(ctx, host, p.member())
	if err != nil || !ok || now.Sub(seen) > o.Idle {
		return false, err
	}
	if err := r.store.Mark(ctx, host, now, p.member()); err != nil {
		return false, err
	}
	r.mu.Lock()
	r.touch(key, now)
	r.mu.Unlock()
	return true, nil
}

// touch notes that this worker wrote a place's activity down at now,
// within maxTouched; caller holds mu.
func (r *Room) touch(key string, now time.Time) {
	if _, ok := r.touched[key]; !ok && len(r.touched) >= maxTouched {
		clear(r.touched)
	}
	r.touched[key] = now
}

// held says whether a ticket's place, last seen at seen, is still as the
// queue held it (move, pick mark it hold short of Idle) and its visitor
// comes for the first time: one inside already was seen since. heldSlack
// allows for the clocks of the worker that held it and this one; a
// visitor idle for nearly Idle that comes back with its old ticket cookie
// is taken for a first.
func held(seen time.Time, o Options, now time.Time) bool {
	return now.Sub(seen) >= o.Idle-hold-heldSlack
}

// heldSlack: see held.
const heldSlack = 5 * time.Second

// placeOf is what the place an address holds is kept under, beside its
// ticket.
func placeOf(addr string) string { return "place " + addr }

// free says whether there is a place for one without a ticket that takes
// none (no browser): fewer inside than the room takes, and nobody waiting
// before it. NewPerMin counts only those who take a place (reserve).
func (r *Room) free(q *queue, o Options) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return q.tickets <= q.served && q.active+q.admitted < int64(o.Active)
}

// reserve takes a place, and one of NewPerMin, for a browser that comes
// without a ticket, if there is one: taken at once, under the lock, so
// those who come while it is written down do not take the same.
func (r *Room) reserve(q *queue, o Options, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if q.tickets > q.served || q.active+q.admitted >= int64(o.Active) {
		return false
	}
	if o.NewPerMin > 0 && newLastMinute(q, now) >= float64(o.NewPerMin) {
		return false
	}
	q.admitted++
	q.newLocal++
	return true
}

// counted counts a visitor reserve let in towards NewPerMin, where every
// worker counts, and gives the reservation back when the count says the
// minute is full already (other workers let in theirs meanwhile): the
// visitor then takes a ticket.
func (r *Room) counted(ctx context.Context, host string, q *queue, o Options, now time.Time) (bool, error) {
	m := now.Unix() / 60
	cur, err := r.store.Admitted(ctx, host, m, 1)
	if err != nil {
		return false, err
	}
	r.mu.Lock()
	prev := q.newPrev
	switch q.newMinute {
	case m:
	case m - 1:
		prev = q.newCur
	default:
		prev = 0
	}
	// Counted in the store now: no longer this worker's own.
	q.newLocal--
	over := sliding(prev, cur-1, now) >= float64(o.NewPerMin)
	if over {
		// Full: the store says so, and this worker lets no one else try
		// until it reads the minute again. Taken only then, so those
		// counted while their reservation still stood are not two each.
		q.admitted--
		if q.newMinute != m { // the minute turned since the last read
			q.newPrev, q.newCur, q.newMinute = prev, 0, m
		}
		q.newCur = max(q.newCur, cur)
	}
	r.mu.Unlock()
	if over {
		_, err = r.store.Admitted(ctx, host, m, -1)
		return false, err
	}
	return true, nil
}

// sliding is the visitors let in over the minute up to now, from the
// counts of this minute and the one before: the one before weighed by how
// much of it is still within the minute, so no minute's turn lets in
// twice as many.
func sliding(prev, cur int64, now time.Time) float64 {
	frac := float64(now.UnixMilli()%60_000) / 60_000
	return float64(prev)*(1-frac) + float64(cur)
}

// newLastMinute is sliding for q as this worker last read it, with those
// it let in since. Caller holds mu.
func newLastMinute(q *queue, now time.Time) float64 {
	m := now.Unix() / 60
	prev, cur := q.newPrev, q.newCur
	switch q.newMinute {
	case m:
	case m - 1: // read in the minute before: its count is the one before now
		prev, cur = cur, 0
	default:
		prev, cur = 0, 0
	}
	return sliding(prev, cur+q.newLocal, now)
}

func (r *Room) failed() Verdict {
	r.Failed.Add(1)
	return Verdict{In: true}
}

// queue is host's queue, read from the store when this worker has not
// read it yet.
func (r *Room) queue(ctx context.Context, host string, now time.Time) *queue {
	r.mu.Lock()
	q := r.queues[host]
	if q == nil {
		if len(r.queues) >= maxHosts {
			r.dropQuiet(now)
		}
		if len(r.queues) >= maxHosts {
			// Names visited within the minutes: one goes, so Tick moves at
			// most maxHosts each second; it is read again from the store
			// when it is visited. The one that goes has the fewest waiting,
			// then the fewest inside, then was visited longest ago: names
			// made up to fill the room, each with one visitor in, go before
			// a room people wait in, which would take as many addresses
			// each to match.
			var least *queue
			name := ""
			for h, c := range r.queues {
				if least == nil || lessBusy(c, least) {
					least, name = c, h
				}
			}
			delete(r.queues, name)
		}
		q = &queue{}
		r.queues[host] = q
	}
	q.visited = now
	fresh := !q.read.IsZero()
	r.mu.Unlock()
	if !fresh {
		r.read(ctx, host, q, r.opt(host, now), now)
	}
	return q
}

// dropQuiet forgets the hosts no request came to lately. Caller holds mu.
func (r *Room) dropQuiet(now time.Time) {
	for h, q := range r.queues {
		if now.Sub(q.visited) > 10*time.Minute {
			delete(r.queues, h)
		}
	}
}

// lessBusy says whether a is less to lose than b, as last read: fewer
// waiting, then fewer inside, then visited longer ago. Caller holds mu.
func lessBusy(a, b *queue) bool {
	if wa, wb := max(a.tickets-a.served, 0), max(b.tickets-b.served, 0); wa != wb {
		return wa < wb
	}
	if a.active != b.active {
		return a.active < b.active
	}
	return a.visited.Before(b.visited)
}

// ordered reports whether q may go by orders drawn: an event set, or
// orders known, or not read yet (a worker new to a queue some went by).
// Caller holds r.mu.
func (q *queue) ordered(o Options) bool {
	return len(o.Events) > 0 || len(q.orders) > 0 || q.read.IsZero()
}

// read takes host's queue from the store.
func (r *Room) read(ctx context.Context, host string, q *queue, o Options, now time.Time) {
	active, err1 := r.store.Active(ctx, host, now.Add(-o.Idle))
	tickets, err2 := r.store.Tickets(ctx, host, 0)
	served, err3 := r.store.Served(ctx, host, 0)
	if err1 != nil || err2 != nil || err3 != nil {
		r.Failed.Add(1)
		return
	}
	var cur, prev int64
	m := now.Unix() / 60
	if o.NewPerMin > 0 {
		var err4, err5 error
		cur, err4 = r.store.Admitted(ctx, host, m, 0)
		prev, err5 = r.store.Admitted(ctx, host, m-1, 0)
		if err4 != nil || err5 != nil {
			r.Failed.Add(1)
			return
		}
	}
	var waiters int64
	if o.Queue == QueueRandom {
		var err error
		if waiters, err = r.store.Waiting(ctx, host, now.Add(-2*Poll)); err != nil {
			r.Failed.Add(1)
			return
		}
	}
	// After served: an order that served went by is among them.
	var ords orders
	ok := true
	r.mu.Lock()
	need := q.ordered(o)
	r.mu.Unlock()
	if need {
		ords, ok = r.loadOrders(ctx, host, q, o, served, tickets, now)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !ok {
		return // as read last, orders and served together
	}
	q.orders = ords
	// A queue made again in the store (its keys gone in Redis) counts from
	// nothing: its pace starts over, not from a fall of served.
	if n := len(q.history); n > 0 && served < q.history[n-1].served {
		q.history = q.history[:0]
	}
	q.active, q.tickets, q.served, q.read, q.admitted = active, tickets, served, now, 0
	q.waiters = waiters
	q.newCur, q.newPrev, q.newMinute, q.newLocal = cur, prev, m, 0
	q.history = append(q.history, point{now, served})
	for len(q.history) > 1 && now.Sub(q.history[0].at) > rateWindow {
		q.history = q.history[1:]
	}
}

// Tick moves the queues of the hosts visited lately, every second: each
// worker reads them, and the one that leads this second lets in as many
// tickets as places came free, holding each for its visitor.
func (r *Room) Tick(ctx context.Context, now time.Time) {
	r.mu.Lock()
	// A note older than touchEvery spares no store read: such go, every
	// touchEvery, room open or not, so the notes hold the last half
	// minute's visitors and nothing of a room long closed.
	if now.Sub(r.pruned) >= touchEvery {
		r.pruned = now
		for k, t := range r.touched {
			if now.Sub(t) >= touchEvery {
				delete(r.touched, k)
			}
		}
	}
	hosts := make([]string, 0, len(r.queues))
	for h, q := range r.queues {
		if now.Sub(q.visited) <= 10*time.Minute {
			hosts = append(hosts, h)
		}
	}
	r.mu.Unlock()
	for _, h := range hosts {
		o := r.opt(h, now)
		r.mu.Lock()
		q := r.queues[h]
		r.mu.Unlock()
		if q == nil {
			continue
		}
		if r.store.Lead(ctx, h, now) {
			r.move(ctx, h, o, now)
		}
		r.read(ctx, h, q, o, now)
	}
}

// move lets in as many tickets as places are free.
// pick draws this second's lot (QueueRandom): as many of those whose page
// asked lately as places are free, at the pace, at random, and holds
// their places as the queue does (marked as if seen hold before Idle ran
// out). They leave the waiting, and count towards the pace now.
func (r *Room) pick(ctx context.Context, host string, o Options, active int64, now time.Time) {
	since := now.Add(-2 * Poll)
	waiting, err := r.store.Waiting(ctx, host, since)
	if err != nil {
		r.Failed.Add(1)
		return
	}
	n := min(int64(o.Active)-active, waiting)
	m := now.Unix() / 60
	if o.NewPerMin > 0 && n > 0 {
		cur, err4 := r.store.Admitted(ctx, host, m, 0)
		prev, err5 := r.store.Admitted(ctx, host, m-1, 0)
		if err4 != nil || err5 != nil {
			r.Failed.Add(1)
			return
		}
		left := int64(math.Ceil(float64(o.NewPerMin) - sliding(prev, cur, now)))
		n = min(n, left, max(1, (int64(o.NewPerMin)+59)/60))
	}
	if n <= 0 {
		return
	}
	picked, err := r.store.Pick(ctx, host, since, n)
	if err != nil {
		r.Failed.Add(1)
		return
	}
	// One inside already (its draw came while it was taken out) is no
	// waiter: out of the draw, its place not given twice.
	var drawn, inside []string
	for _, mb := range picked {
		if seen, ok, err := r.store.Seen(ctx, host, mb); err == nil && ok && now.Sub(seen) <= o.Idle {
			inside = append(inside, mb)
		} else {
			drawn = append(drawn, mb)
		}
	}
	if len(inside) > 0 {
		_ = r.store.Unwait(ctx, host, inside...)
	}
	if len(drawn) == 0 {
		return
	}
	if o.NewPerMin > 0 {
		if _, err := r.store.Admitted(ctx, host, m, int64(len(drawn))); err != nil {
			r.Failed.Add(1)
			return
		}
	}
	// The member a ticket waits under is the one it is let in under.
	if err := r.store.Mark(ctx, host, now.Add(-o.Idle+hold), drawn...); err != nil {
		r.Failed.Add(1)
		return
	}
	if err := r.store.Unwait(ctx, host, drawn...); err != nil {
		r.Failed.Add(1)
	}
}

func (r *Room) move(ctx context.Context, host string, o Options, now time.Time) {
	_ = r.store.Forget(ctx, host, now.Add(-o.Idle))
	active, err1 := r.store.Active(ctx, host, now.Add(-o.Idle))
	tickets, err2 := r.store.Tickets(ctx, host, 0)
	served, err3 := r.store.Served(ctx, host, 0)
	if err1 != nil || err2 != nil || err3 != nil {
		r.Failed.Add(1)
		return
	}
	if tickets > served {
		// Tickets out, and no page of one asked for Idle: those who had them
		// left (or were drawn by lot). The queue is empty: it counts as
		// served, so whoever comes next comes straight in, and a queue
		// switched to another way does not let in tickets nobody holds. Idle,
		// not a few polls: a tab in the background asks seldom.
		if w, err := r.store.Waiting(ctx, host, now.Add(-o.Idle)); err == nil && w == 0 {
			if _, err := r.store.Served(ctx, host, tickets-served); err != nil {
				r.Failed.Add(1)
				return
			}
			served = tickets
		}
	}
	if o.prequeue(now) {
		return // nobody goes in before the event starts
	}
	if o.Queue == QueueRandom {
		r.pick(ctx, host, o, active, now)
		return
	}
	n := min(int64(o.Active)-active, tickets-served)
	if n <= 0 {
		return
	}
	// The pre-queues go in in the orders drawn, as kept now (read after
	// served: one another worker drew meanwhile is among them) and as this
	// worker knows them; that of an event with Shuffle that started not
	// before this worker has it (read).
	var ords orders
	r.mu.Lock()
	q := r.queues[host]
	need := q != nil && q.ordered(o)
	if need {
		ords = q.orders
	}
	r.mu.Unlock()
	if need {
		s, err := r.store.Orders(ctx, host)
		if err != nil {
			r.Failed.Add(1)
			return
		}
		stored, _ := parseOrders(s)
		ords = stored.with(ords...)
	}
	if o.drawn != nil && !ords.has(o.drawn.Start.Unix()) {
		return
	}
	m := now.Unix() / 60
	if o.NewPerMin > 0 && n > 0 {
		cur, err4 := r.store.Admitted(ctx, host, m, 0)
		prev, err5 := r.store.Admitted(ctx, host, m-1, 0)
		if err4 != nil || err5 != nil {
			r.Failed.Add(1)
			return
		}
		// What the minute has left, rounded up so the pace is kept and not
		// one short; and at most a second's share of it each second, so the
		// queue moves evenly rather than all at the minute's turn.
		left := int64(math.Ceil(float64(o.NewPerMin) - sliding(prev, cur, now)))
		n = min(n, left, max(1, (int64(o.NewPerMin)+59)/60))
		if n <= 0 {
			return
		}
		// Counted first: a worker reading meanwhile sees the minute as full
		// as it is about to be, and a failure after errs on the safe side.
		if _, err := r.store.Admitted(ctx, host, m, n); err != nil {
			r.Failed.Add(1)
			return
		}
	}
	if n <= 0 {
		return
	}
	// Each place let in counts as taken until its visitor comes, for hold:
	// marked as if it had been seen that long before Idle ran out.
	members := make([]string, 0, n)
	for p := served + 1; p <= served+n; p++ {
		members = append(members, Pass{Ticket: true, N: ords.ticketAt(p)}.member())
	}
	if err := r.store.Mark(ctx, host, now.Add(-o.Idle+hold), members...); err != nil {
		r.Failed.Add(1)
		return
	}
	if _, err := r.store.Served(ctx, host, n); err != nil {
		r.Failed.Add(1)
	}
	_ = r.store.Unwait(ctx, host, members...) // let in: they wait no more
}

// wait estimates how long ahead tickets take, from how fast the queue
// moved lately; 0 when it did not.
func (r *Room) wait(host string, ahead int64) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	q := r.queues[host]
	if q == nil || len(q.history) < 2 {
		return 0
	}
	first, last := q.history[0], q.history[len(q.history)-1]
	moved, took := last.served-first.served, last.at.Sub(first.at)
	if moved <= 0 || took <= 0 {
		return 0
	}
	return time.Duration(float64(max(ahead, 1)) / float64(moved) * float64(took))
}

// Statuses are the rooms of the hosts visited lately.
func (r *Room) Statuses(now time.Time) []Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Status
	for h, q := range r.queues {
		if now.Sub(q.visited) > 10*time.Minute {
			continue
		}
		o := r.opt(h, now)
		host, name := SplitKey(h)
		st := Status{Host: host, Room: name, Active: q.active + q.admitted, Capacity: o.Active, Waiting: max(0, q.tickets-q.served), Read: q.read,
			NewPerMin: o.NewPerMin}
		if o.Queue == QueueRandom {
			st.Queue, st.Waiting = o.Queue, q.waiters
		} else if o.Queue == QueueReject {
			st.Queue = o.Queue
		}
		if o.NewPerMin > 0 {
			st.NewLastMin = int64(newLastMinute(q, now))
		}
		if e := o.event; e != nil {
			st.Event = &EventStatus{Name: e.Name, Opens: e.Opens(), Start: e.Start, End: e.End, Shuffle: e.Shuffle && o.Queue != QueueRandom}
			st.Prequeue = o.prequeue(now)
		}
		if len(q.history) >= 2 {
			first, last := q.history[0], q.history[len(q.history)-1]
			if m := last.at.Sub(first.at).Minutes(); m > 0 {
				st.PerMin = float64(last.served-first.served) / m
			}
		}
		out = append(out, st)
	}
	return out
}

func randomN() int64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return int64(binary.BigEndian.Uint64(b[:]) >> 1)
}
