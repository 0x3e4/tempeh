package room

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// permute is a permutation of [0, n) for every n and seed, and unpermute
// its inverse.
func TestPermute(t *testing.T) {
	for _, seed := range []uint64{0, 1, 0xdeadbeef, 1 << 63} {
		for n := int64(1); n <= 300; n++ {
			seen := make([]bool, n)
			for x := range n {
				y := permute(seed, n, x)
				if y < 0 || y >= n || seen[y] {
					t.Fatalf("seed %d n %d: %d goes to %d, taken or out of range", seed, n, x, y)
				}
				seen[y] = true
				if back := unpermute(seed, n, y); back != x {
					t.Fatalf("seed %d n %d: %d back to %d", seed, n, y, back)
				}
			}
		}
	}
	// A large one, in part.
	n := int64(3_000_001)
	for x := int64(0); x < n; x += 9973 {
		if back := unpermute(42, n, permute(42, n, x)); back != x {
			t.Fatalf("large: %d back to %d", x, back)
		}
	}
	// Another seed, another order.
	same := 0
	for x := range int64(100) {
		if permute(1, 100, x) == permute(2, 100, x) {
			same++
		}
	}
	if same > 20 {
		t.Errorf("%d of 100 in the same place with another seed", same)
	}
}

func TestOrder(t *testing.T) {
	d := &order{start: 1, served: 10, tickets: 20, seed: 7}
	got := map[int64]bool{}
	for n := int64(11); n <= 20; n++ {
		p := d.place(n)
		if p <= 10 || p > 20 || got[p] {
			t.Fatalf("ticket %d at %d", n, p)
		}
		got[p] = true
		if d.ticketAt(p) != n {
			t.Fatalf("place %d holds %d, want %d", p, d.ticketAt(p), n)
		}
	}
	for _, n := range []int64{1, 10, 21, 500} { // before the pre-queue, and after it
		if d.place(n) != n || d.ticketAt(n) != n {
			t.Errorf("%d moved", n)
		}
	}
	var none *order
	if none.place(5) != 5 || none.ticketAt(5) != 5 {
		t.Error("no order moves tickets")
	}
	if back, ok := parseOrder(d.String()); !ok || back != *d {
		t.Errorf("kept as %q, read back %+v", d.String(), back)
	}
	for _, bad := range []string{"", "1 2 3", "1 20 10 7", "a b c d", "1 -1 3 4"} {
		if _, ok := parseOrder(bad); ok {
			t.Errorf("%q read as an order", bad)
		}
	}
}

func eventRoom(active int, queue string, e Event) *Room {
	return New(NewMemory(), func(string) Options {
		return Options{Active: active, Idle: 5 * time.Minute, Queue: queue, Events: []Event{e}}
	})
}

// Before an event starts, its pre-queue: the room is open, nobody new
// comes in, those who come wait for it, in turn; from its start the queue
// moves. Those inside stay.
func TestEventPrequeue(t *testing.T) {
	start := t0.Add(30 * time.Minute)
	e := Event{Name: "launch", Start: start, End: start.Add(time.Hour), Prequeue: 30 * time.Minute, Active: 2}
	r := New(NewMemory(), func(string) Options {
		return Options{Active: 100, Idle: 5 * time.Minute, Events: []Event{e}}
	})
	ctx := context.Background()
	before := t0.Add(-time.Minute)
	if r.Scheduled("shop", before) || !r.Scheduled("shop", t0) || !r.Scheduled("shop", start.Add(time.Hour-time.Second)) || r.Scheduled("shop", start.Add(time.Hour)) {
		t.Fatal("open from start less prequeue to end")
	}
	// One inside from before the pre-queue stays in.
	inside := r.Visit(ctx, "shop", nil, "in", true, before)
	if !inside.In {
		t.Fatalf("before the pre-queue: %+v", inside)
	}
	if v := r.Visit(ctx, "shop", inside.Pass, "in", true, t0.Add(time.Minute)); !v.In {
		t.Errorf("one inside, in the pre-queue: %+v", v)
	}
	at := t0.Add(time.Minute)
	a := r.Visit(ctx, "shop", nil, "a", true, at)
	b := r.Visit(ctx, "shop", nil, "b", true, at)
	if a.In || a.Ticket != 1 || !a.Starts.Equal(start) || a.Shuffle || b.Ticket != 2 || b.Ahead != 1 {
		t.Fatalf("pre-queue: %+v %+v", a, b)
	}
	if a.Wait != 29*time.Minute {
		t.Errorf("wait %s, want the time to the start", a.Wait)
	}
	if s := r.Visit(ctx, "shop", nil, "s", false, at); s.In || !s.Full || !s.Starts.Equal(start) {
		t.Errorf("a script in the pre-queue: %+v", s)
	}
	// The queue does not move before the start, though places are free.
	for now := at; now.Before(start); now = now.Add(4 * time.Minute) { // their pages ask
		r.Tick(ctx, now)
		r.Visit(ctx, "shop", a.Pass, "a", true, now)
		r.Visit(ctx, "shop", b.Pass, "b", true, now)
		r.Visit(ctx, "shop", inside.Pass, "in", true, now)
	}
	if v := r.Visit(ctx, "shop", a.Pass, "a", true, start.Add(-time.Second)); v.In {
		t.Fatalf("let in before the start: %+v", v)
	}
	// From the start, the event's numbers: two inside at once, the one
	// from before among them.
	r.Visit(ctx, "shop", inside.Pass, "in", true, start.Add(-time.Minute)) // still active
	if o := r.For("shop", start); o.Active != 2 {
		t.Errorf("the event's active: %d", o.Active)
	}
	r.Tick(ctx, start)
	if v := r.Visit(ctx, "shop", a.Pass, "a", true, start); !v.In || !v.Admitted {
		t.Errorf("a at the start: %+v", v)
	}
	if v := r.Visit(ctx, "shop", b.Pass, "b", true, start); v.In || v.Ahead != 0 || !v.Starts.IsZero() {
		t.Errorf("b, no place yet: %+v", v)
	}
}

// With Shuffle, the pre-queue goes in in an order drawn at the start, not
// the order its tickets were taken in; those who come after the start
// come after them.
func TestEventShuffle(t *testing.T) {
	start := t0.Add(10 * time.Minute)
	r := eventRoom(5, "", Event{Name: "sale", Start: start, End: start.Add(time.Hour), Prequeue: time.Hour, Shuffle: true})
	ctx := context.Background()
	const n = 50
	passes := make([]*Pass, n+1)
	for i := 1; i <= n; i++ {
		v := r.Visit(ctx, "shop", nil, fmt.Sprint("addr", i), true, t0)
		if v.Ticket != int64(i) || !v.Shuffle || v.Ahead != 0 || v.Waiting != int64(i) {
			t.Fatalf("visitor %d: %+v", i, v)
		}
		passes[i] = v.Pass
	}
	// Their pages ask, up to the start.
	for at := t0; at.Before(start); at = at.Add(4 * time.Minute) {
		r.Tick(ctx, at)
		for i := 1; i <= n; i++ {
			r.Visit(ctx, "shop", passes[i], fmt.Sprint("addr", i), true, at)
		}
	}
	// At the start the order is drawn (the first read), then the queue
	// moves by it.
	r.Tick(ctx, start)
	late := r.Visit(ctx, "shop", nil, "late", true, start)
	r.Tick(ctx, start.Add(time.Second))
	var in []int
	ahead := map[int64]bool{}
	for i := 1; i <= n; i++ {
		v := r.Visit(ctx, "shop", passes[i], fmt.Sprint("addr", i), true, start.Add(time.Second))
		switch {
		case v.In:
			in = append(in, i)
		case v.Shuffle || !v.Starts.IsZero() || ahead[v.Ahead]:
			t.Errorf("visitor %d after the draw: %+v", i, v)
		default:
			ahead[v.Ahead] = true
		}
	}
	if len(in) != 5 || len(ahead) != n-5 {
		t.Fatalf("let in %v, %d waiting with a place each", in, len(ahead))
	}
	if fmt.Sprint(in) == "[1 2 3 4 5]" {
		t.Error("let in in the order they came: no draw")
	}
	if late.Ticket != n+1 {
		t.Fatalf("late: %+v", late)
	}
	if v := r.Visit(ctx, "shop", late.Pass, "late", true, start.Add(time.Second)); v.In || v.Ahead != n-5 {
		t.Errorf("one who came after the start waits behind the pre-queue: %+v", v)
	}
}

// With Shuffle, until the worker has the order drawn at the start, no
// ticket of the pre-queue goes in, and each is told it is being drawn.
func TestEventShuffleNotDrawnYet(t *testing.T) {
	start := t0.Add(time.Minute)
	r := eventRoom(5, "", Event{Name: "sale", Start: start, End: start.Add(time.Hour), Prequeue: time.Hour, Shuffle: true})
	ctx := context.Background()
	a := r.Visit(ctx, "shop", nil, "a", true, t0)
	if v := r.Visit(ctx, "shop", a.Pass, "a", true, start); v.In || !v.Shuffle || !v.Starts.Equal(start) {
		t.Errorf("not drawn yet: %+v", v)
	}
}

// An event with queue reject still takes its pre-queue in; by lot, those
// who came before the start draw from it with the same chance.
func TestEventQueues(t *testing.T) {
	start := t0.Add(time.Minute)
	ctx := context.Background()
	r := eventRoom(1, QueueReject, Event{Name: "drop", Start: start, End: start.Add(time.Hour), Prequeue: time.Hour})
	if v := r.Visit(ctx, "shop", nil, "a", true, t0); v.Rejected || v.Ticket != 1 {
		t.Errorf("reject, in the pre-queue: %+v", v)
	}
	r = eventRoom(1, "", Event{Name: "drop", Start: start, End: start.Add(time.Hour), Prequeue: time.Hour, Queue: QueueRandom, Shuffle: true})
	v := r.Visit(ctx, "shop", nil, "a", true, t0)
	if !v.Lot || v.Shuffle || !v.Starts.Equal(start) || v.In {
		t.Errorf("by lot, in the pre-queue: %+v", v)
	}
	r.Tick(ctx, t0.Add(time.Second))
	if v := r.Visit(ctx, "shop", v.Pass, "a", true, t0.Add(time.Second)); v.In {
		t.Errorf("drawn before the start: %+v", v)
	}
	r.Visit(ctx, "shop", v.Pass, "a", true, start.Add(-5*time.Second)) // its page asks
	r.Tick(ctx, start)
	if v := r.Visit(ctx, "shop", v.Pass, "a", true, start); !v.In {
		t.Errorf("not drawn at the start, the only one: %+v", v)
	}
}

// The event on is the one applied; one over, or to come, is not.
func TestEventAt(t *testing.T) {
	first := Event{Name: "one", Start: t0, End: t0.Add(time.Hour), Active: 10, NewPerMin: -1, Queue: QueueRandom}
	second := Event{Name: "two", Start: t0.Add(2 * time.Hour), End: t0.Add(3 * time.Hour), Shuffle: true}
	o := Options{Active: 100, NewPerMin: 60, Events: []Event{first, second}}
	if got := o.at(t0.Add(time.Minute)); got.Active != 10 || got.NewPerMin != 0 || got.Queue != QueueRandom || got.event.Name != "one" || got.drawn != nil {
		t.Errorf("during one: %+v", got)
	}
	if got := o.at(t0.Add(90 * time.Minute)); got.Active != 100 || got.NewPerMin != 60 || got.event != nil {
		t.Errorf("between: %+v", got)
	}
	got := o.at(t0.Add(150 * time.Minute))
	if got.event == nil || got.event.Name != "two" || got.drawn == nil || got.drawn.Name != "two" {
		t.Errorf("during two: %+v", got)
	}
	// Over, it draws nothing more: the order drawn stays in the store.
	if got := o.at(t0.Add(5 * time.Hour)); got.event != nil || got.drawn != nil {
		t.Errorf("after two: %+v", got)
	}
	// Only the event on draws: not one with Shuffle of a wider pattern
	// while the host's own, without, holds the room.
	own := Event{Name: "own", Start: t0, End: t0.Add(time.Hour)}
	wide := Event{Name: "wide", Start: t0, End: t0.Add(time.Hour), Shuffle: true}
	if got := (Options{Events: []Event{own, wide}}).at(t0.Add(time.Minute)); got.event.Name != "own" || got.drawn != nil {
		t.Errorf("the host's own event: %+v", got)
	}
}

func TestOrders(t *testing.T) {
	os := orders{{start: 1, served: 0, tickets: 10, seed: 3}, {start: 2, served: 10, tickets: 10}, {start: 3, served: 12, tickets: 30, seed: 9}}
	back, ok := parseOrders(os.String())
	if !ok || back.String() != os.String() {
		t.Fatalf("read back %v %v", back, ok)
	}
	if none, ok := parseOrders(""); !ok || none != nil {
		t.Error("no orders")
	}
	for _, bad := range []string{"1 0 10 3;2 5 20 1", "1 0 10 3;x", strings.Repeat("1 0 0 0;", maxOrders) + "1 0 0 0"} {
		if _, ok := parseOrders(bad); ok {
			t.Errorf("%q read as orders", bad)
		}
	}
	// Each keeps its places among its own tickets; between them, in turn.
	for n := int64(1); n <= 35; n++ {
		p := os.place(n)
		if os.ticketAt(p) != n {
			t.Fatalf("ticket %d: place %d, back %d", n, p, os.ticketAt(p))
		}
		switch {
		case n <= 10 && (p < 1 || p > 10), n > 12 && n <= 30 && (p < 13 || p > 30), (n == 11 || n == 12 || n > 30) && p != n:
			t.Errorf("ticket %d at %d", n, p)
		}
	}
	if !os.has(2) || os.has(4) || os.last() != 30 {
		t.Error("has, last")
	}
	if left := os.left(10, 0); len(left) != 1 || left[0].start != 3 {
		t.Errorf("left %v", left)
	}
	if left := os.left(10, 2); len(left) != 2 || left[0].start != 2 {
		t.Errorf("left, keeping the event's own %v", left)
	}
}

// shuffled is a room with one event with Shuffle on shop, its pre-queue
// of n, whose pages asked up to the start; it returns their passes.
func shuffled(t *testing.T, r *Room, n int, start time.Time) []*Pass {
	t.Helper()
	ctx := context.Background()
	passes := make([]*Pass, n+1)
	for i := 1; i <= n; i++ {
		passes[i] = r.Visit(ctx, "shop", nil, fmt.Sprint("addr", i), true, t0).Pass
	}
	for at := t0; at.Before(start); at = at.Add(4 * time.Minute) {
		r.Tick(ctx, at)
		for i := 1; i <= n; i++ {
			r.Visit(ctx, "shop", passes[i], fmt.Sprint("addr", i), true, at)
		}
	}
	return passes
}

// lost counts the tickets of passes whose holder lost its place: void, a
// new ticket given.
func lost(r *Room, passes []*Pass, at time.Time) (in, gone int) {
	ctx := context.Background()
	for i := 1; i < len(passes); i++ {
		if passes[i] == nil {
			continue
		}
		v := r.Visit(ctx, "shop", passes[i], fmt.Sprint("addr", i), true, at)
		switch {
		case v.In:
			in++
			passes[i] = nil
		case v.Ticket != passes[i].N:
			gone++
		}
	}
	return in, gone
}

// An order drawn counts until its tickets are all in, whatever becomes of
// its event: Shuffle turned off, the event taken out, or its start moved
// (a new draw, after it) — no ticket waiting loses its place.
func TestOrderOutlivesItsEvent(t *testing.T) {
	start := t0.Add(10 * time.Minute)
	sale := Event{Name: "sale", Start: start, End: start.Add(time.Hour), Prequeue: time.Hour, Shuffle: true}
	for name, change := range map[string]func(Event) []Event{
		"shuffle off": func(e Event) []Event { e.Shuffle = false; return []Event{e} },
		"taken out":   func(Event) []Event { return nil },
		"moved":       func(e Event) []Event { e.Start = e.Start.Add(-time.Second); return []Event{e} },
	} {
		t.Run(name, func(t *testing.T) {
			events := []Event{sale}
			r := New(NewMemory(), func(string) Options { return Options{Active: 5, Idle: 5 * time.Minute, Events: events} })
			ctx := context.Background()
			passes := shuffled(t, r, 30, start)
			r.Tick(ctx, start)
			r.Tick(ctx, start.Add(time.Second))
			in, gone := lost(r, passes, start.Add(time.Second))
			if in != 5 || gone != 0 {
				t.Fatalf("at the start: %d in, %d lost", in, gone)
			}
			events = change(sale)
			// Those inside leave; the queue moves on, the pages asking.
			for at := start.Add(time.Minute); at.Before(start.Add(40 * time.Minute)); at = at.Add(time.Minute) {
				r.Tick(ctx, at)
				i, g := lost(r, passes, at)
				in, gone = in+i, gone+g
			}
			if gone != 0 || in < 25 {
				t.Errorf("%d let in, %d lost their place", in, gone)
			}
		})
	}
}

// Two events with Shuffle back to back: the second's draw starts after the
// first's tickets, so those of the first still waiting keep their places.
func TestOrdersBackToBack(t *testing.T) {
	start := t0.Add(10 * time.Minute)
	a := Event{Name: "a", Start: start, End: start.Add(10 * time.Minute), Prequeue: time.Hour, Shuffle: true}
	b := Event{Name: "b", Start: a.End, End: a.End.Add(time.Hour), Shuffle: true}
	r := New(NewMemory(), func(string) Options { return Options{Active: 5, Idle: 5 * time.Minute, Events: []Event{a, b}} })
	ctx := context.Background()
	passes := shuffled(t, r, 30, start)
	in, gone := 0, 0
	for at := start; at.Before(b.Start.Add(30 * time.Minute)); at = at.Add(time.Minute) {
		r.Tick(ctx, at)
		i, g := lost(r, passes, at)
		in, gone = in+i, gone+g
	}
	if gone != 0 || in < 25 {
		t.Errorf("%d let in, %d lost their place", in, gone)
	}
	q := r.queues["shop"]
	if len(q.orders) == 0 || !q.orders.has(b.Start.Unix()) {
		t.Errorf("b's draw: %v", q.orders)
	}
}

// A worker whose clock is behind takes the order another drew at the
// start from the store: no ticket loses its place at it.
func TestOrderClockBehind(t *testing.T) {
	start := t0.Add(10 * time.Minute)
	sale := Event{Name: "sale", Start: start, End: start.Add(time.Hour), Prequeue: time.Hour, Shuffle: true}
	store := NewMemory()
	opts := func(string) Options { return Options{Active: 5, Idle: 5 * time.Minute, Events: []Event{sale}} }
	ahead, behind := New(store, opts), New(store, opts)
	ctx := context.Background()
	passes := shuffled(t, ahead, 20, start)
	behind.Visit(ctx, "shop", passes[1], "addr1", true, t0)
	ahead.Tick(ctx, start)
	ahead.Tick(ctx, start.Add(time.Second)) // let in by the order drawn
	lag := start.Add(-2 * time.Second)
	behind.Tick(ctx, lag)
	in, gone := lost(behind, passes, lag)
	if gone != 0 {
		t.Errorf("%d lost their place at the worker behind (%d in)", gone, in)
	}
}

// failing is a store whose Draw fails, or keeps what is not an order.
type failing struct {
	*Memory
	kept string
	err  error
}

func (f failing) Draw(context.Context, string, int64, string, time.Duration) (string, error) {
	return f.kept, f.err
}

// An order no worker can keep, or one kept that is none: the pre-queue
// goes in in turn rather than not at all.
func TestOrderNotKept(t *testing.T) {
	start := t0.Add(10 * time.Minute)
	sale := Event{Name: "sale", Start: start, End: start.Add(time.Hour), Prequeue: time.Hour, Shuffle: true}
	for name, s := range map[string]failing{
		"error":    {Memory: NewMemory(), err: errors.New("no SET NX GET")},
		"not ours": {Memory: NewMemory(), kept: "x"},
	} {
		t.Run(name, func(t *testing.T) {
			r := New(s, func(string) Options { return Options{Active: 5, Idle: 5 * time.Minute, Events: []Event{sale}} })
			ctx := context.Background()
			passes := shuffled(t, r, 10, start)
			at := start
			for range drawTries + 1 {
				r.Tick(ctx, at)
				at = at.Add(time.Second)
			}
			r.Tick(ctx, at)
			if in, gone := lost(r, passes, at); in != 5 || gone != 0 {
				t.Errorf("%d in, %d lost", in, gone)
			}
		})
	}
}

// noLead is a worker that never leads: it only reads.
type noLead struct{ Store }

func (noLead) Lead(context.Context, string, time.Time) bool { return false }

// Back to back, the first event's tickets all in before the second
// starts: a worker whose clock is behind draws the first again, and takes
// its order as first drawn, beside the second's — whose tickets keep their
// places, at it and at every other worker.
func TestOrdersBackToBackClockBehind(t *testing.T) {
	aStart := t0.Add(10 * time.Minute)
	a := Event{Name: "a", Start: aStart, End: aStart.Add(10 * time.Minute), Prequeue: time.Hour, Shuffle: true}
	b := Event{Name: "b", Start: a.End, End: a.End.Add(time.Hour), Shuffle: true, Active: 10}
	store := NewMemory()
	opts := func(string) Options { return Options{Active: 5, Idle: 5 * time.Minute, Events: []Event{a, b}} }
	ahead, behind := New(store, opts), New(noLead{store}, opts)
	ctx := context.Background()
	passes := map[int]*Pass{}
	visit := func(r *Room, i int, at time.Time) Verdict {
		v := r.Visit(ctx, "shop", passes[i], fmt.Sprint("addr", i), true, at)
		if v.Pass != nil {
			passes[i] = v.Pass
		}
		return v
	}
	for at := t0; at.Before(aStart); at = at.Add(4 * time.Minute) {
		ahead.Tick(ctx, at)
		for i := 1; i <= 3; i++ {
			visit(ahead, i, at)
		}
	}
	ahead.Tick(ctx, aStart)
	ahead.Tick(ctx, aStart.Add(time.Second))
	for i := 1; i <= 3; i++ {
		if v := visit(ahead, i, aStart.Add(time.Second)); !v.In {
			t.Fatalf("a's pre-queue, %d: %+v", i, v)
		}
	}
	behind.Visit(ctx, "shop", passes[1], "addr1", true, aStart.Add(2*time.Second))
	for i := 4; i <= 25; i++ { // during a: 2 walk in, 20 take tickets
		visit(ahead, i, aStart.Add(time.Minute))
	}
	for at := aStart.Add(time.Minute); at.Before(b.Start); at = at.Add(time.Minute) {
		ahead.Tick(ctx, at)
		behind.Visit(ctx, "shop", passes[1], "addr1", true, at)
		behind.Tick(ctx, at)
		for i := 1; i <= 25; i++ {
			visit(ahead, i, at)
		}
	}
	ahead.Tick(ctx, b.Start)
	ahead.Tick(ctx, b.Start.Add(time.Second))
	lag := b.Start.Add(-time.Second)
	behind.Tick(ctx, lag)
	for _, r := range []*Room{behind, ahead} {
		for i := 6; i <= 25; i++ {
			if v := visit(r, i, lag); !v.In && v.Ticket != passes[i].N {
				t.Errorf("ticket %d lost its place", passes[i].N)
			}
		}
	}
	if os, _ := parseOrders(store.orders["shop"]); !os.has(b.Start.Unix()) {
		t.Errorf("b's order gone from the store: %q", store.orders["shop"])
	}
}

// Its start moved and moved back: the order first drawn for it comes back
// beside the one drawn for the start between, and nobody loses a place.
func TestOrderMovedBack(t *testing.T) {
	start := t0.Add(10 * time.Minute)
	sale := Event{Name: "sale", Start: start, End: start.Add(time.Hour), Prequeue: time.Hour, Shuffle: true}
	events := []Event{sale}
	r := New(NewMemory(), func(string) Options { return Options{Active: 5, Idle: 5 * time.Minute, Events: events} })
	ctx := context.Background()
	passes := map[int]*Pass{}
	visit := func(i int, at time.Time) Verdict {
		v := r.Visit(ctx, "shop", passes[i], fmt.Sprint("addr", i), true, at)
		if v.Pass != nil {
			passes[i] = v.Pass
		}
		return v
	}
	for at := t0; at.Before(start); at = at.Add(4 * time.Minute) {
		r.Tick(ctx, at)
		for i := 1; i <= 5; i++ {
			visit(i, at)
		}
	}
	r.Tick(ctx, start)
	r.Tick(ctx, start.Add(time.Second))
	for i := 1; i <= 25; i++ { // 1..5 in; 6..25 take tickets
		visit(i, start.Add(time.Second))
	}
	moved := sale
	moved.Start = start.Add(-time.Second)
	events = []Event{moved} // a new draw, over 6..25
	at := start.Add(time.Minute)
	r.Tick(ctx, at)
	for i := 1; i <= 25; i++ {
		visit(i, at)
	}
	at = at.Add(6 * time.Minute) // the first five left: five places
	for i := 6; i <= 25; i++ {
		visit(i, at.Add(-time.Minute))
	}
	r.Tick(ctx, at)
	r.Tick(ctx, at.Add(time.Second))
	events = []Event{sale}
	at = at.Add(2 * time.Second)
	r.Tick(ctx, at)
	for i := 6; i <= 25; i++ {
		if v := visit(i, at); !v.In && v.Ticket != passes[i].N {
			t.Errorf("ticket %d lost its place", passes[i].N)
		}
	}
	if q := r.queues["shop"]; !q.orders.has(start.Unix()) || !q.orders.has(moved.Start.Unix()) {
		t.Errorf("orders %v", q.orders)
	}
}

// keepFailing is a store that fails to keep the orders, once or for good,
// or loses them.
type keepFailing struct {
	*Memory
	fails *int
}

func (s keepFailing) Keep(ctx context.Context, host, orders string, ttl time.Duration) error {
	if *s.fails > 0 {
		*s.fails--
		return errors.New("down")
	}
	return s.Memory.Keep(ctx, host, orders, ttl)
}

// An order the store failed to keep, or lost, is kept again from the
// worker that knows it: its tickets keep their places past the event's
// end.
func TestOrderKeptAgain(t *testing.T) {
	start := t0.Add(10 * time.Minute)
	sale := Event{Name: "sale", Start: start, End: start.Add(5 * time.Minute), Prequeue: time.Hour, Shuffle: true}
	fails := 1
	s := keepFailing{NewMemory(), &fails}
	r := New(s, func(string) Options { return Options{Active: 5, Idle: 5 * time.Minute, Events: []Event{sale}} })
	ctx := context.Background()
	passes := shuffled(t, r, 30, start)
	in, gone := 0, 0
	for at := start; at.Before(start.Add(40 * time.Minute)); at = at.Add(time.Minute) {
		if at.Equal(start.Add(10 * time.Minute)) {
			s.Memory.mu.Lock()
			clear(s.Memory.orders) // lost, after the event
			s.Memory.mu.Unlock()
		}
		r.Tick(ctx, at)
		i, g := lost(r, passes, at)
		in, gone = in+i, gone+g
	}
	if gone != 0 || in < 25 {
		t.Errorf("%d let in, %d lost their place", in, gone)
	}
	if os, _ := parseOrders(s.Memory.orders["shop"]); !os.has(start.Unix()) {
		t.Errorf("not kept again: %q", s.Memory.orders["shop"])
	}
}

// drawsFailing is a store whose Draw fails as often as told.
type drawsFailing struct {
	*Memory
	fails *int
}

func (s drawsFailing) Draw(ctx context.Context, host string, start int64, order string, ttl time.Duration) (string, error) {
	if *s.fails > 0 {
		*s.fails--
		return "", errors.New("down")
	}
	return s.Memory.Draw(ctx, host, start, order, ttl)
}

// The failures to draw count per event: one that went in turn leaves the
// next a full set of tries.
func TestOrderDrawFailsPerEvent(t *testing.T) {
	one := Event{Name: "one", Start: t0.Add(10 * time.Minute), End: t0.Add(20 * time.Minute), Prequeue: time.Hour, Shuffle: true}
	two := Event{Name: "two", Start: t0.Add(2 * time.Hour), End: t0.Add(3 * time.Hour), Prequeue: 30 * time.Minute, Shuffle: true}
	fails := drawTries
	r := New(drawsFailing{NewMemory(), &fails}, func(string) Options { return Options{Active: 5, Idle: 5 * time.Minute, Events: []Event{one, two}} })
	ctx := context.Background()
	shuffled(t, r, 3, one.Start)
	at := one.Start
	for range drawTries {
		r.Tick(ctx, at)
		at = at.Add(time.Second)
	}
	if q := r.queues["shop"]; !q.orders.has(one.Start.Unix()) {
		t.Fatalf("one not in turn after %d failures: %v", drawTries, q.orders)
	}
	pre := two.Start.Add(-time.Minute)
	for i := range 5 {
		p := r.Visit(ctx, "shop", nil, fmt.Sprint("two", i), true, pre.Add(-10*time.Minute)).Pass
		r.Visit(ctx, "shop", p, fmt.Sprint("two", i), true, pre)
	}
	r.Tick(ctx, pre)
	fails = 1
	r.Tick(ctx, two.Start)
	if q := r.queues["shop"]; q.orders.has(two.Start.Unix()) {
		t.Errorf("two given up after one failure: %v", q.orders)
	}
	r.Tick(ctx, two.Start.Add(time.Second))
	for _, d := range r.queues["shop"].orders {
		if d.start == two.Start.Unix() && d.tickets == d.served {
			t.Errorf("two in turn, not drawn: %v", r.queues["shop"].orders)
		}
	}
}
