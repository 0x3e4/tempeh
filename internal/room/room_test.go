package room

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func newRoom(active int) *Room {
	return New(NewMemory(), func(string) Options { return Options{Active: active, Idle: 5 * time.Minute} })
}

// Visitors come in while there are places; then they wait in order, one
// ticket per address, and a client that is no browser is told the room is
// full.
func TestQueue(t *testing.T) {
	r := newRoom(2)
	ctx := context.Background()
	a := r.Visit(ctx, "shop", nil, "a", true, t0)
	b := r.Visit(ctx, "shop", nil, "b", true, t0)
	if !a.In || a.Pass == nil || !a.Pass.Inside || !b.In || b.Pass == nil || a.Pass.N == b.Pass.N {
		t.Fatalf("the first two: %+v %+v", a, b)
	}
	if !a.Admitted || !b.Admitted {
		t.Errorf("straight in counts as let in: %+v %+v", a, b)
	}
	c := r.Visit(ctx, "shop", nil, "c", true, t0)
	if c.In || c.Ticket != 1 || c.Ahead != 0 || c.Pass == nil || !c.Pass.Ticket || !c.Full {
		t.Fatalf("the third: %+v", c)
	}
	d := r.Visit(ctx, "shop", nil, "d", true, t0)
	if d.In || d.Ticket != 2 || d.Ahead != 1 {
		t.Fatalf("the fourth: %+v", d)
	}
	// The same address again, without its cookie: the same ticket.
	if again := r.Visit(ctx, "shop", nil, "c", true, t0.Add(time.Second)); again.Ticket != 1 {
		t.Errorf("c again: %+v", again)
	}
	// A script: no page to wait on.
	if s := r.Visit(ctx, "shop", nil, "s", false, t0); s.In || !s.Full {
		t.Errorf("a script: %+v", s)
	}
	// Those inside stay in.
	if v := r.Visit(ctx, "shop", a.Pass, "a", true, t0.Add(time.Minute)); !v.In || v.Pass != nil || v.Admitted {
		t.Errorf("a inside: %+v", v)
	}
	// Another host has its own room.
	if v := r.Visit(ctx, "blog", nil, "c", true, t0); !v.In {
		t.Errorf("another host: %+v", v)
	}

	// Their pages ask, as they do every Poll.
	r.Visit(ctx, "shop", c.Pass, "c", true, t0.Add(3*time.Minute))
	r.Visit(ctx, "shop", d.Pass, "d", true, t0.Add(3*time.Minute))
	// b leaves: after Idle its place is free, and ticket 1 is let in.
	now := t0.Add(5*time.Minute + 30*time.Second)
	r.Visit(ctx, "shop", a.Pass, "a", true, now.Add(-time.Second)) // a is still active
	r.Tick(ctx, now)
	if v := r.Visit(ctx, "shop", d.Pass, "d", true, now); v.In || v.Ahead != 0 {
		t.Errorf("d, next: %+v", v)
	}
	in := r.Visit(ctx, "shop", c.Pass, "c", true, now)
	if !in.In || in.Pass == nil || !in.Pass.Inside || !in.Pass.Ticket || in.Pass.N != 1 {
		t.Fatalf("c let in: %+v", in)
	}
	if !in.Admitted {
		t.Errorf("c, its turn come, counts as let in: %+v", in)
	}
	// The ticket cookie again, as an old one sent anew: its place, no
	// second let-in.
	if v := r.Visit(ctx, "shop", c.Pass, "c", true, now.Add(500*time.Millisecond)); !v.In || v.Admitted {
		t.Errorf("c's ticket again: %+v", v)
	}
	// Full again: d waits.
	r.Tick(ctx, now.Add(time.Second))
	if v := r.Visit(ctx, "shop", d.Pass, "d", true, now.Add(time.Second)); v.In {
		t.Errorf("d while full: %+v", v)
	}
	st := r.Statuses(now.Add(time.Second))
	for _, s := range st {
		if s.Host == "shop" && (s.Active != 2 || s.Waiting != 1 || s.Capacity != 2) {
			t.Errorf("status %+v", s)
		}
	}
}

// A place let in that its visitor never takes is free again after hold.
func TestHeldPlaceFrees(t *testing.T) {
	r := newRoom(1)
	ctx := context.Background()
	a := r.Visit(ctx, "shop", nil, "a", true, t0)
	b := r.Visit(ctx, "shop", nil, "b", true, t0)
	c := r.Visit(ctx, "shop", nil, "c", true, t0)
	if !a.In || b.Ticket != 1 || c.Ticket != 2 {
		t.Fatalf("%+v %+v %+v", a, b, c)
	}
	r.Visit(ctx, "shop", b.Pass, "b", true, t0.Add(4*time.Minute)) // their pages ask
	r.Visit(ctx, "shop", c.Pass, "c", true, t0.Add(4*time.Minute))
	// a leaves; b is let in but never comes back.
	now := t0.Add(6 * time.Minute)
	r.Tick(ctx, now)
	if v := r.Visit(ctx, "shop", c.Pass, "c", true, now); v.In || v.Ahead != 0 {
		t.Fatalf("c behind b's held place: %+v", v)
	}
	now = now.Add(hold + time.Second)
	r.Tick(ctx, now)
	r.Tick(ctx, now.Add(time.Second))
	if v := r.Visit(ctx, "shop", c.Pass, "c", true, now.Add(time.Second)); !v.In {
		t.Errorf("c after b's place freed: %+v", v)
	}
	// b, coming after its place went, missed its turn: its ticket is void,
	// and it takes a new one, behind the others.
	if v := r.Visit(ctx, "shop", b.Pass, "b", true, now.Add(2*time.Second)); v.In || v.Ticket != 3 {
		t.Errorf("b late: %+v", v)
	}
}

// A visitor inside who went quiet for Idle has lost its place: it comes in
// again as anyone, and waits if others do.
func TestIdleLosesPlace(t *testing.T) {
	r := newRoom(1)
	ctx := context.Background()
	a := r.Visit(ctx, "shop", nil, "a", true, t0)
	b := r.Visit(ctx, "shop", nil, "b", true, t0.Add(time.Second))
	now := t0.Add(5*time.Minute + 2*time.Second)
	if v := r.Visit(ctx, "shop", a.Pass, "a", true, now); v.In || v.Ticket != 2 {
		t.Errorf("a after Idle, behind b: %+v (b %+v)", v, b)
	}
}

// How long it waits is how fast the queue moved lately.
func TestWaitEstimate(t *testing.T) {
	r := newRoom(1)
	ctx := context.Background()
	now := t0
	r.Visit(ctx, "shop", nil, "first", true, now)
	var last Verdict
	for i := range 12 {
		last = r.Visit(ctx, "shop", nil, "w"+string(rune('a'+i)), true, now)
	}
	if last.Wait != 0 {
		t.Errorf("no pace yet: %v", last.Wait)
	}
	// One place a minute frees: the queue moves one a minute.
	for m := 1; m <= 3; m++ {
		now = t0.Add(time.Duration(m)*time.Minute + 5*time.Minute)
		r.Visit(ctx, "shop", last.Pass, "wl", true, now.Add(-time.Second)) // its page asks
		r.Tick(ctx, now)
		now = now.Add(hold + time.Second) // nobody takes the place: it frees again
		r.Tick(ctx, now)
	}
	v := r.Visit(ctx, "shop", last.Pass, "wl", true, now)
	if v.In || v.Wait <= 0 || v.Wait > 2*time.Hour {
		t.Errorf("estimate: %+v", v)
	}
}

type broken struct{ *Memory }

func (broken) Tickets(context.Context, string, int64) (int64, error) { return 0, errors.New("down") }

// A store that does not answer lets the requests through: the room keeps
// no one out by failing.
func TestStoreDown(t *testing.T) {
	r := New(broken{NewMemory()}, func(string) Options { return Options{Active: 1} })
	ctx := context.Background()
	for i := range 3 {
		if v := r.Visit(ctx, "shop", nil, string(rune('a'+i)), true, t0); !v.In {
			t.Errorf("visit %d: %+v", i, v)
		}
	}
	if r.Failed.Load() == 0 {
		t.Error("not counted")
	}
}

// One address takes one place: coming again without its cookie, it gets
// the place it holds while that is in use; others still find theirs.
func TestOnePlaceAnAddress(t *testing.T) {
	r := newRoom(3)
	ctx := context.Background()
	first := r.Visit(ctx, "shop", nil, "a", true, t0)
	for i := range 50 {
		v := r.Visit(ctx, "shop", nil, "a", true, t0.Add(time.Duration(i)*time.Second))
		if !v.In || v.Pass == nil || v.Pass.N != first.Pass.N {
			t.Fatalf("a's visit %d: %+v, held %d", i, v, first.Pass.N)
		}
	}
	for _, addr := range []string{"b", "c"} {
		if v := r.Visit(ctx, "shop", nil, addr, true, t0.Add(time.Minute)); !v.In {
			t.Errorf("%s found no place: %+v", addr, v)
		}
	}
	// Once its place went idle, the address takes a place as anyone.
	now := t0.Add(7 * time.Minute)
	r.Tick(ctx, now)
	if v := r.Visit(ctx, "shop", nil, "a", true, now); !v.In || v.Pass == nil || v.Pass.N == first.Pass.N {
		t.Errorf("a after idle: %+v", v)
	}
}

// What a worker notes of the places it let in stays bounded, and goes
// once too old to spare a store read, whether anyone comes back or not.
func TestTouchedBounded(t *testing.T) {
	r := New(NewMemory(), func(string) Options { return Options{Active: 1_000_000, Idle: 5 * time.Minute} })
	ctx := context.Background()
	for i := range 2000 {
		r.Visit(ctx, "shop", nil, fmt.Sprintf("a%d", i), true, t0)
	}
	if n := len(r.touched); n != 2000 {
		t.Fatalf("%d noted", n)
	}
	r.Tick(ctx, t0.Add(touchEvery))
	if n := len(r.touched); n != 0 {
		t.Errorf("%d notes after touchEvery", n)
	}
	r.mu.Lock()
	for i := range maxTouched + 10 {
		r.touch(fmt.Sprintf("k%d", i), t0)
	}
	n := len(r.touched)
	r.mu.Unlock()
	if n > maxTouched {
		t.Errorf("%d notes past maxTouched", n)
	}
}

// NewPerMin bounds those let in over a minute: past it, visitors wait
// though places are free, and the queue moves at that pace.
func TestNewPerMinute(t *testing.T) {
	r := New(NewMemory(), func(string) Options { return Options{Active: 100, Idle: 5 * time.Minute, NewPerMin: 3} })
	ctx := context.Background()
	at := t0.Add(10 * time.Second) // ten seconds into a minute
	for i, addr := range []string{"a", "b", "c"} {
		if v := r.Visit(ctx, "shop", nil, addr, true, at); !v.In {
			t.Fatalf("visitor %d: %+v", i, v)
		}
	}
	// A script holds no place: it comes through while places are free and
	// nobody waits.
	if s := r.Visit(ctx, "shop", nil, "s", false, at); !s.In {
		t.Errorf("a script: %+v", s)
	}
	d := r.Visit(ctx, "shop", nil, "d", true, at)
	if d.In || d.Ticket != 1 {
		t.Fatalf("the fourth in a minute: %+v", d)
	}
	// The same minute on: still three in it, d waits.
	r.Tick(ctx, at.Add(20*time.Second))
	if v := r.Visit(ctx, "shop", d.Pass, "d", true, at.Add(20*time.Second)); v.In {
		t.Errorf("d within the minute: %+v", v)
	}
	// The next minute, half through: the three weigh half, so one more.
	next := t0.Add(90 * time.Second)
	r.Tick(ctx, next)
	if v := r.Visit(ctx, "shop", d.Pass, "d", true, next); !v.In {
		t.Errorf("d the next minute: %+v", v)
	}
	st := r.Statuses(next)
	if len(st) != 1 || st[0].NewPerMin != 3 || st[0].NewLastMin < 2 {
		t.Errorf("status %+v", st)
	}
}

func TestSliding(t *testing.T) {
	at := t0.Add(15 * time.Second)
	if got := sliding(40, 10, at); got != 40 {
		t.Errorf("a quarter in: %v, want 30+10", got)
	}
}

// With a full queue, the pace lets in what it says a minute, not one less:
// N=1 one a minute, N=60 one a second.
func TestPaceSteady(t *testing.T) {
	for _, per := range []int{1, 3, 60} {
		r := New(NewMemory(), func(string) Options { return Options{Active: 100_000, Idle: time.Hour, NewPerMin: per} })
		ctx := context.Background()
		for i := range 2000 { // a queue that never runs dry
			r.Visit(ctx, "shop", nil, fmt.Sprintf("q%d", i), true, t0)
		}
		// The first minute went to those who came straight in: measured from
		// the next, three whole minutes, a tick a second.
		for s := 0; s <= 60; s++ {
			r.Tick(ctx, t0.Add(time.Duration(s)*time.Second))
		}
		start, _ := r.store.Served(ctx, "shop", 0)
		for s := 61; s <= 240; s++ {
			r.Tick(ctx, t0.Add(time.Duration(s)*time.Second))
		}
		end, _ := r.store.Served(ctx, "shop", 0)
		got, want := end-start, int64(3*per)
		if got < want-1 || got > want+1 {
			t.Errorf("pace %d: %d let in over three minutes, want about %d", per, got, want)
		}
	}
}

// Many browsers at once, the queue empty: no more than the pace come in.
func TestPaceUnderRush(t *testing.T) {
	r := New(NewMemory(), func(string) Options { return Options{Active: 1000, Idle: time.Hour, NewPerMin: 10} })
	ctx := context.Background()
	at := t0.Add(5 * time.Second)
	results := make(chan bool, 200)
	for i := range 200 {
		go func() { results <- r.Visit(ctx, "shop", nil, fmt.Sprintf("r%d", i), true, at).In }()
	}
	in := 0
	for range 200 {
		if <-results {
			in++
		}
	}
	if in != 10 {
		t.Errorf("%d let in at once, want 10", in)
	}
}

// By lot: those who wait draw the places that came free, whenever they
// came; as many get in as places were free.
func TestLottery(t *testing.T) {
	r := New(NewMemory(), func(string) Options { return Options{Active: 2, Idle: 5 * time.Minute, Queue: QueueRandom} })
	ctx := context.Background()
	a := r.Visit(ctx, "shop", nil, "a", true, t0)
	r.Visit(ctx, "shop", nil, "b", true, t0)
	var waiting []*Pass
	for _, addr := range []string{"c", "d", "e", "f"} {
		v := r.Visit(ctx, "shop", nil, addr, true, t0)
		if v.In || !v.Lot || v.Pass == nil {
			t.Fatalf("%s: %+v", addr, v)
		}
		waiting = append(waiting, v.Pass)
	}
	r.Visit(ctx, "shop", a.Pass, "a", true, t0.Add(3*time.Minute)) // a stays; b does not
	// b leaves: one place, drawn among the four.
	now := t0.Add(5*time.Minute + 10*time.Second)
	for i, p := range waiting { // their pages ask: they draw, and are counted
		r.Visit(ctx, "shop", p, []string{"c", "d", "e", "f"}[i], true, now.Add(-time.Second))
	}
	r.Visit(ctx, "shop", a.Pass, "a", true, now.Add(-time.Second))
	r.Tick(ctx, now)
	in := 0
	for round := range 4 { // a minute of asking
		for i, p := range waiting {
			if p == nil {
				continue
			}
			v := r.Visit(ctx, "shop", p, []string{"c", "d", "e", "f"}[i], true, now.Add(time.Duration(round)*Poll))
			if v.In {
				if !v.Admitted {
					t.Errorf("drawn, not counted as let in: %+v", v)
				}
				if again := r.Visit(ctx, "shop", p, "x", true, now.Add(time.Duration(round)*Poll+time.Second)); !again.In || again.Admitted {
					t.Errorf("drawn, its ticket again: %+v", again)
				}
				in++
				waiting[i] = nil
			} else if v.Waiting < 1 {
				t.Errorf("waiting %+v", v)
			}
		}
	}
	if in != 1 {
		t.Errorf("%d let in by lot, want the one place", in)
	}
	if st := r.Statuses(now); len(st) != 1 || st[0].Queue != QueueRandom || st[0].Waiting < 3 {
		t.Errorf("status %+v", st)
	}
}

// By lot, a ticket's number is no head start: a late one wins as often.
func TestLotteryFair(t *testing.T) {
	first, last := 0, 0
	for range 400 {
		r := New(NewMemory(), func(string) Options { return Options{Active: 1, Idle: time.Minute, Queue: QueueRandom} })
		ctx := context.Background()
		r.store.Mark(ctx, "shop", t0, "a1") // the one place, taken
		var passes []*Pass
		for i := range 20 {
			v := r.Visit(ctx, "shop", nil, fmt.Sprintf("w%d", i), true, t0)
			passes = append(passes, v.Pass)
		}
		now := t0.Add(2 * time.Minute) // a1 has left
		for i, p := range passes {
			r.Visit(ctx, "shop", p, fmt.Sprintf("w%d", i), true, now.Add(-time.Second))
		}
		r.Tick(ctx, now)
		// They ask in an order of chance, as pages do; whoever draws first
		// gets it.
		order := rand.Perm(20)
		for i := 0; i < 400; i++ {
			k := order[i%20]
			if v := r.Visit(ctx, "shop", passes[k], fmt.Sprintf("w%d", k), true, now); v.In {
				if k < 10 {
					first++
				} else {
					last++
				}
				break
			}
		}
	}
	if first == 0 || last == 0 || first > 3*last || last > 3*first {
		t.Errorf("early %d, late %d: the lot favours one half", first, last)
	}
}

// No queue: full is full, and the visitor is told to come back later.
func TestReject(t *testing.T) {
	r := New(NewMemory(), func(string) Options { return Options{Active: 1, Idle: 5 * time.Minute, Queue: QueueReject} })
	ctx := context.Background()
	a := r.Visit(ctx, "shop", nil, "a", true, t0)
	if !a.In {
		t.Fatalf("a: %+v", a)
	}
	b := r.Visit(ctx, "shop", nil, "b", true, t0)
	if b.In || !b.Rejected || b.Pass != nil || b.Ticket != 0 || !b.Full {
		t.Errorf("b: %+v", b)
	}
	if v := r.Visit(ctx, "shop", a.Pass, "a", true, t0.Add(time.Minute)); !v.In {
		t.Errorf("a stays in: %+v", v)
	}
}

// By lot, asking more often than the page does wins nothing.
func TestLotteryFastAskerGainsNothing(t *testing.T) {
	fast := 0
	const trials = 300
	for range trials {
		r := New(NewMemory(), func(string) Options { return Options{Active: 1, Idle: time.Minute, Queue: QueueRandom} })
		ctx := context.Background()
		r.store.Mark(ctx, "shop", t0, "a1")
		var passes []*Pass
		for i := range 20 {
			passes = append(passes, r.Visit(ctx, "shop", nil, fmt.Sprintf("w%d", i), true, t0).Pass)
		}
		now := t0.Add(2 * time.Minute) // a1 has left: one place
		for s := 0; s < 15; s++ {      // w0 asks every second, the rest once
			r.Visit(ctx, "shop", passes[0], "w0", true, now.Add(time.Duration(s-15)*time.Second))
		}
		for i := 1; i < 20; i++ {
			r.Visit(ctx, "shop", passes[i], fmt.Sprintf("w%d", i), true, now.Add(-time.Duration(i%15)*time.Second))
		}
		r.Tick(ctx, now)
		if v := r.Visit(ctx, "shop", passes[0], "w0", true, now.Add(time.Second)); v.In {
			fast++
		}
	}
	// A fair share is 1 in 20, 15 of 300; far more is an advantage.
	if fast > 40 {
		t.Errorf("the fast asker won %d of %d", fast, trials)
	}
}

// By lot, the room lets in at the pace while many wait, and the drawn
// are no longer counted as waiting.
func TestLotteryPace(t *testing.T) {
	r := New(NewMemory(), func(string) Options {
		return Options{Active: 100_000, Idle: time.Hour, NewPerMin: 60, Queue: QueueRandom}
	})
	ctx := context.Background()
	r.store.Mark(ctx, "shop", t0, "a0")
	r.store.Tickets(ctx, "shop", 1) // someone waits: newcomers take tickets
	var passes []*Pass
	for i := range 300 {
		passes = append(passes, r.Visit(ctx, "shop", nil, fmt.Sprintf("w%d", i), true, t0).Pass)
	}
	in := map[int]bool{}
	for s := 1; s <= 120; s++ {
		at := t0.Add(time.Duration(s) * time.Second)
		for i, p := range passes { // each page asks every Poll
			if !in[i] && (s+i)%15 == 0 {
				if v := r.Visit(ctx, "shop", p, fmt.Sprintf("w%d", i), true, at); v.In {
					in[i] = true
				}
			}
		}
		r.Tick(ctx, at)
	}
	// Two minutes at 60 a minute; those drawn in the last 15 s have not
	// asked yet.
	if len(in) < 100 || len(in) > 125 {
		t.Errorf("%d let in by lot over two minutes at 60 a minute", len(in))
	}
	if w, _ := r.store.Waiting(ctx, "shop", t0); w > int64(300-len(in)) {
		t.Errorf("%d still waiting, %d let in: the drawn still count", w, len(in))
	}
}

// When nobody's page asked for Idle, the queue is empty: who comes next
// comes straight in, whatever the way, and a switch to reject turns away
// nobody for tickets nobody holds.
func TestQueueEmptiesOfDeadTickets(t *testing.T) {
	queue := QueueRandom
	r := New(NewMemory(), func(string) Options { return Options{Active: 1, Idle: time.Minute, Queue: queue} })
	ctx := context.Background()
	r.Visit(ctx, "shop", nil, "a", true, t0)
	for i := range 5 {
		r.Visit(ctx, "shop", nil, fmt.Sprintf("w%d", i), true, t0) // and they all leave
	}
	later := t0.Add(3 * time.Minute)
	r.Tick(ctx, later)
	queue = QueueReject
	if v := r.Visit(ctx, "shop", nil, "late", true, later.Add(time.Second)); !v.In {
		t.Errorf("a newcomer to an empty room: %+v", v)
	}
}

// Tickets of pages that stopped asking for a while (a tab in the
// background), counted out when the queue looked empty, are void: they
// do not all come in at once past the room.
func TestCaughtUpTicketsAreVoid(t *testing.T) {
	for _, q := range []string{QueueFIFO, QueueRandom} {
		r := New(NewMemory(), func(string) Options { return Options{Active: 2, Idle: 5 * time.Minute, Queue: q} })
		ctx := context.Background()
		a := r.Visit(ctx, "shop", nil, "a", true, t0)
		b := r.Visit(ctx, "shop", nil, "b", true, t0)
		var passes []*Pass
		for i := range 10 {
			passes = append(passes, r.Visit(ctx, "shop", nil, fmt.Sprintf("w%d", i), true, t0).Pass)
		}
		// Long after, only a and b are still about, and nobody's page asked
		// for Idle: the queue counts as empty.
		for m := 1; m <= 7; m++ {
			at := t0.Add(time.Duration(m) * time.Minute)
			r.Visit(ctx, "shop", a.Pass, "a", true, at)
			r.Visit(ctx, "shop", b.Pass, "b", true, at)
			r.Tick(ctx, at)
		}
		back := t0.Add(7*time.Minute + time.Second)
		in := 0
		for i, p := range passes { // the background tabs wake up
			if v := r.Visit(ctx, "shop", p, fmt.Sprintf("w%d", i), true, back); v.In {
				in++
			}
		}
		if in != 0 {
			t.Errorf("%s: %d old tickets came in past a full room", q, in)
		}
	}
}

// A ticket taken while nobody waits is not counted out by the leader
// reading it before its page is marked: a full room stays full.
func TestNewTicketNotCaughtUp(t *testing.T) {
	r := New(NewMemory(), func(string) Options { return Options{Active: 1, Idle: 5 * time.Minute} })
	ctx := context.Background()
	a := r.Visit(ctx, "shop", nil, "a", true, t0)
	// The ticket exists, its page not marked yet: the leader moves now.
	n, _ := r.store.Tickets(ctx, "shop", 1)
	r.Visit(ctx, "shop", a.Pass, "a", true, t0.Add(time.Second))
	r.Tick(ctx, t0.Add(time.Second))
	if v := r.ticket(ctx, "shop", r.queue(ctx, "shop", t0.Add(2*time.Second)), n, true, r.opt("shop", t0.Add(2*time.Second)), t0.Add(2*time.Second)); v.In {
		t.Errorf("a ticket counted out came in: %+v", v)
	}
}

// A full store of holds, of other rooms' places, weakens no room's one
// place an address: the new hold is kept, another goes.
func TestOnePlaceAnAddressWhenFull(t *testing.T) {
	old := maxMemoryMembers
	maxMemoryMembers = 64
	defer func() { maxMemoryMembers = old }()
	r := newRoom(3)
	ctx := context.Background()
	m := r.store.(*Memory)
	for i := range maxMemoryMembers {
		m.Hold(ctx, fmt.Sprintf("other%d.example.com", i), "x", 1, 24*time.Hour)
	}
	first := r.Visit(ctx, "shop", nil, "a", true, t0)
	if !first.In || first.Pass == nil {
		t.Fatalf("a: %+v", first)
	}
	for i := range 20 {
		v := r.Visit(ctx, "shop", nil, "a", true, t0.Add(time.Duration(i)*time.Second))
		if !v.In || v.Pass == nil || v.Pass.N != first.Pass.N {
			t.Fatalf("a's visit %d took another place: %+v, held %d", i, v, first.Pass.N)
		}
	}
	if v := r.Visit(ctx, "shop", nil, "b", true, t0.Add(time.Minute)); !v.In {
		t.Errorf("b found no place: %+v", v)
	}
	if n := len(m.held); n > maxMemoryMembers {
		t.Errorf("%d holds, bound %d", n, maxMemoryMembers)
	}
}

// The holds are all hosts', swept once a second, not once for each host
// a worker moves: with many queues the sweep would run as often, each
// time over every hold, the store locked.
func TestHoldsSweptOnceASecond(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	m.Hold(ctx, "shop", "a", 1, time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	m.Forget(ctx, "shop", t0)
	if len(m.held) != 0 {
		t.Fatalf("a hold past its time stayed: %d", len(m.held))
	}
	m.Hold(ctx, "blog", "b", 1, time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	m.swept = time.Now() // just swept, whatever the machine took meanwhile
	for i := range 100 {
		m.Forget(ctx, fmt.Sprintf("host%d", i), t0)
	}
	if len(m.held) != 1 {
		t.Fatalf("swept again within the second: %d holds", len(m.held))
	}
	if n, _ := m.TicketOf(ctx, "blog", "b"); n != 0 {
		t.Errorf("a hold past its time, not swept yet, still counts: %d", n)
	}
	m.swept = m.swept.Add(-time.Second)
	m.Forget(ctx, "shop", t0)
	if len(m.held) != 0 {
		t.Errorf("a second later: %d holds", len(m.held))
	}
}

// Without Redis, memory keeps at most maxMemoryHosts queues: full, those
// used longest ago go, never one in use. A queue made again counts on
// from past every ticket it gave, and a queue unused for sharedTTL goes,
// as its keys would in Redis.
func TestMemoryHostsBounded(t *testing.T) {
	old := maxMemoryHosts
	maxMemoryHosts = 20
	defer func() { maxMemoryHosts = old }()
	ctx := context.Background()
	m := NewMemory()
	m.Tickets(ctx, "early", 7)
	m.Served(ctx, "early", 7)  // nobody waits: first to go
	m.Tickets(ctx, "waits", 5) // five wait: stays, though used long ago
	m.Tickets(ctx, "busy", 3)
	m.Tickets(ctx, "planted", 9) // a ticket left waiting on a made-up name, used no more
	m.last["planted"] = time.Now().Add(-10 * time.Second)
	for i := range 50 {
		m.Tickets(ctx, fmt.Sprintf("name%d.example.com", i), 1)
		m.Tickets(ctx, "busy", 0) // its room moves every second
	}
	for name, n := range map[string]int{"last": len(m.last), "tickets": len(m.tickets), "served": len(m.served), "seen": len(m.seen)} {
		if n > maxMemoryHosts {
			t.Errorf("%s: %d hosts, bound %d", name, n, maxMemoryHosts)
		}
	}
	for _, h := range []string{"busy", "waits"} {
		if _, ok := m.last[h]; !ok {
			t.Errorf("%s went", h)
		}
	}
	if n, _ := m.Served(ctx, "waits", 9); n != 5 {
		t.Errorf("served past the tickets: %d", n)
	}
	for _, h := range []string{"early", "planted"} {
		if _, ok := m.last[h]; ok {
			t.Fatalf("%s stayed", h)
		}
	}
	tickets, _ := m.Tickets(ctx, "early", 0)
	served, _ := m.Served(ctx, "early", 0)
	if tickets < 7 || served != tickets {
		t.Errorf("made again: tickets %d, served %d; want both past 7", tickets, served)
	}

	m.last["busy"] = time.Now().Add(-sharedTTL - time.Minute)
	m.swept = time.Time{}
	m.Forget(ctx, "other", t0)
	if _, ok := m.last["busy"]; ok {
		t.Error("a queue unused for sharedTTL stayed")
	}
}

// A ticket of a queue memory let go is void when it comes back: its
// holder comes in as anyone, and waits behind no place nobody holds.
func TestTicketOfQueueLetGo(t *testing.T) {
	r := newRoom(1)
	ctx := context.Background()
	a := r.Visit(ctx, "shop", nil, "a", true, t0)
	var last Verdict
	for _, addr := range []string{"b", "c", "d"} {
		last = r.Visit(ctx, "shop", nil, addr, true, t0)
	}
	if !a.In || last.Ticket != 3 {
		t.Fatalf("a %+v, d %+v", a, last)
	}
	m := r.store.(*Memory)
	m.mu.Lock()
	m.forgetHost("shop")
	m.mu.Unlock()
	now := t0.Add(2 * time.Second)
	r.Tick(ctx, now)
	if v := r.Visit(ctx, "shop", last.Pass, "d", true, now); !v.In {
		t.Errorf("d's old ticket: %+v", v)
	}
}

// The room keeps at most maxHosts queues: full, with none quiet for ten
// minutes, the one visited longest ago goes, so Tick moves no more.
func TestRoomQueuesBounded(t *testing.T) {
	r := newRoom(10)
	ctx := context.Background()
	for i := range maxHosts + 5 {
		r.queue(ctx, fmt.Sprintf("h%d.example.com", i), t0.Add(time.Duration(i)*time.Millisecond))
	}
	r.mu.Lock()
	n := len(r.queues)
	_, first := r.queues["h0.example.com"]
	_, newest := r.queues[fmt.Sprintf("h%d.example.com", maxHosts+4)]
	r.mu.Unlock()
	if n != maxHosts || first || !newest {
		t.Errorf("%d queues, the first kept %v, the newest %v", n, first, newest)
	}
}

// A queue let go from the room's while a visit is under way is read all
// the same: no panic with the room's lock held, which would stop every
// visit after it.
func TestQueueLetGoDuringVisit(t *testing.T) {
	d := &dropStore{Memory: NewMemory()}
	r := New(d, func(string) Options { return Options{Active: 1, Idle: 5 * time.Minute} })
	d.r = r
	ctx := context.Background()
	r.Visit(ctx, "shop", nil, "a", true, t0)
	if b := r.Visit(ctx, "shop", nil, "b", true, t0); b.Ticket != 1 {
		t.Fatalf("b: %+v", b)
	}
	d.drop = true
	if v := r.Visit(ctx, "shop", nil, "b", true, t0.Add(time.Second)); v.Ticket != 1 {
		t.Errorf("b again, its queue let go meanwhile: %+v", v)
	}
	d.drop = false
	if v := r.Visit(ctx, "shop", nil, "c", true, t0.Add(2*time.Second)); v.Ticket != 2 {
		t.Errorf("the room after it: %+v", v)
	}
}

// dropStore lets the room's queue of a host go as a visit asks for the
// ticket its address holds, as a flood of other names would.
type dropStore struct {
	*Memory
	r    *Room
	drop bool
}

func (d *dropStore) TicketOf(ctx context.Context, host, addr string) (int64, error) {
	if d.drop {
		d.r.mu.Lock()
		delete(d.r.queues, host)
		d.r.mu.Unlock()
	}
	return d.Memory.TicketOf(ctx, host, addr)
}

// Full, the room lets go of a made-up name before a queue people wait in,
// though that was visited first.
func TestRoomKeepsQueueWithWaiting(t *testing.T) {
	r := newRoom(1)
	ctx := context.Background()
	r.Visit(ctx, "shop", nil, "a", true, t0)
	if b := r.Visit(ctx, "shop", nil, "b", true, t0); b.Ticket != 1 {
		t.Fatalf("b: %+v", b)
	}
	for i := range maxHosts + 5 {
		at := t0.Add(time.Duration(i+1) * time.Millisecond)
		r.Visit(ctx, fmt.Sprintf("h%d.example.com", i), nil, "x", true, at)
	}
	r.mu.Lock()
	_, kept := r.queues["shop"]
	n := len(r.queues)
	r.mu.Unlock()
	if !kept || n != maxHosts {
		t.Errorf("shop kept %v, %d queues", kept, n)
	}
}
