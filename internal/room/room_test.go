package room

import (
	"context"
	"errors"
	"fmt"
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
	if v := r.Visit(ctx, "shop", a.Pass, "a", true, t0.Add(time.Minute)); !v.In || v.Pass != nil {
		t.Errorf("a inside: %+v", v)
	}
	// Another host has its own room.
	if v := r.Visit(ctx, "blog", nil, "c", true, t0); !v.In {
		t.Errorf("another host: %+v", v)
	}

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
	// b, coming late, waited its turn: it is let in too.
	if v := r.Visit(ctx, "shop", b.Pass, "b", true, now.Add(2*time.Second)); !v.In {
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
