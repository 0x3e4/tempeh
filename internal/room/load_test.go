package room

import (
	"fmt"
	"testing"
	"time"
)

// What is at a host's upstream now, and over the last 30 seconds how fast
// it answered and how often it failed.
func TestLoad(t *testing.T) {
	l := NewLoad()
	now := t0
	var done []*Flight
	for range 3 {
		done = append(done, l.Begin("shop", now))
	}
	if m := l.Measures(now)["shop"]; m.InFlight != 3 || m.Answers != 0 {
		t.Fatalf("three at it: %+v", m)
	}
	done[0].Done(30*time.Millisecond, false, now)
	done[0].Done(30*time.Millisecond, false, now) // twice counts once
	done[1].Done(0, true, now)
	done[2].Done(300*time.Millisecond, false, now)
	m := l.Measures(now)["shop"]
	if m.InFlight != 0 || m.Answers != 3 || m.Failed != 1 || m.Median != 50*time.Millisecond { // the lower median of 30ms and 300ms, as its bin
		t.Fatalf("answered: %+v", m)
	}
	// Past the window, nothing of it is left.
	if m := l.Measures(now.Add(31 * time.Second))["shop"]; m.Answers != 0 {
		t.Errorf("after 30s: %+v", m)
	}
	var nilLoad *Load
	f := nilLoad.Begin("shop", now)
	f.Away()
	f.Back()
	f.Done(time.Second, false, now)
}

// While tempeh waits on the visitor's body, the request is not at the
// upstream; away when done, it is not taken out twice.
func TestFlightAway(t *testing.T) {
	l := NewLoad()
	now := t0
	f := l.Begin("shop", now)
	f.Away()
	f.Away()
	if m := l.Measures(now)["shop"]; m.InFlight != 0 {
		t.Fatalf("away: %+v", m)
	}
	f.Back()
	f.Back()
	if m := l.Measures(now)["shop"]; m.InFlight != 1 {
		t.Fatalf("back: %+v", m)
	}
	f.Away()
	f.Done(10*time.Millisecond, false, now)
	f.Back() // after Done: nothing
	if m := l.Measures(now)["shop"]; m.InFlight != 0 || m.Answers != 1 {
		t.Fatalf("done while away: %+v", m)
	}
}

// A threshold set and crossed is an overload; a window of a few answers
// is not, whatever they took.
func TestAutoOver(t *testing.T) {
	a := Auto{InFlight: 100, Latency: 2 * time.Second, Errors: 30}
	for _, c := range []struct {
		m    Measure
		over bool
	}{
		{Measure{InFlight: 99}, false},
		{Measure{InFlight: 100}, true},
		{Measure{Answers: 50, Timed: 50, Median: 3200 * time.Millisecond}, true},
		{Measure{Answers: 50, Timed: 5, Median: 25 * time.Second}, false}, // too few
		{Measure{Answers: 50, Timed: 50, Median: 1600 * time.Millisecond}, false},
		{Measure{Answers: 50, Failed: 15}, true},
		{Measure{Answers: 50, Failed: 14}, false},
		{Measure{Answers: 10, Failed: 10}, false},
	} {
		if got := a.Over(c.m) != ""; got != c.over {
			t.Errorf("%+v: %v", c.m, got)
		}
	}
	if (Auto{}).On() || (Auto{For: time.Hour}).Over(Measure{InFlight: 1e6}) != "" {
		t.Error("no threshold set")
	}
}

// Full, a host its visitors come to now is measured still: the host seen
// longest ago makes room, however many names others keep fresh. Only a
// host with a request at its upstream stays whatever comes.
func TestLoadFullMakesRoom(t *testing.T) {
	l := NewLoad()
	now := t0
	busy := l.Begin("busy", now) // seen first, but at work
	for i := range maxLoadHost - 1 {
		l.Begin(fmt.Sprintf("h%d", i), now.Add(time.Duration(i)*time.Millisecond)).Done(time.Millisecond, false, now)
	}
	later := now.Add(10 * time.Second) // all seen within the minute
	if f := l.Begin("shop", later); f == nil {
		t.Fatal("a new host while full: not measured")
	} else {
		f.Done(time.Millisecond, false, later)
	}
	m := l.Measures(later)
	switch {
	case m["shop"].Answers != 1:
		t.Errorf("shop: %+v", m["shop"])
	case m["busy"].InFlight != 1:
		t.Errorf("the host at work went: %+v", m["busy"])
	case len(l.hosts) != maxLoadHost:
		t.Errorf("%d hosts kept", len(l.hosts))
	}
	if _, ok := l.hosts["h0"]; ok {
		t.Error("the host seen longest ago stayed")
	}
	if _, ok := l.hosts["h1"]; !ok {
		t.Error("more than one went")
	}
	busy.Done(time.Millisecond, false, later)

	// Every host at work: a new one is not measured, and none goes.
	full := NewLoad()
	for i := range maxLoadHost {
		full.Begin(fmt.Sprintf("h%d", i), now)
	}
	if f := full.Begin("shop", later); f != nil || len(full.hosts) != maxLoadHost {
		t.Errorf("all at work: %v, %d hosts", f, len(full.hosts))
	}
}

// Full, what goes first is a host unseen for a minute, then one of the
// names with the fewest answers: a host with its window of answers is not
// reset by names sent once to fill the map, though seen before them. A
// request waiting on its upload keeps its host too: it comes back to it.
func TestLoadFullKeepsWhatCounts(t *testing.T) {
	fill := func(l *Load, from int, at time.Time) {
		for i := from; len(l.hosts) < maxLoadHost; i++ {
			l.Begin(fmt.Sprintf("n%d", i), at).Done(time.Millisecond, false, at)
		}
	}
	now := t0
	l := NewLoad()
	uploading := l.Begin("upload", now) // seen long ago, but open
	uploading.Away()                    // not at the upstream meanwhile
	l.Begin("stale", now).Done(time.Millisecond, false, now)
	busy := now.Add(50 * time.Second)
	for range 25 { // the real host: answers in the window, seen before the names
		l.Begin("shop", busy).Done(time.Millisecond, false, busy)
	}
	fill(l, 0, now.Add(55*time.Second))
	later := now.Add(65 * time.Second)
	if l.Begin("x", later) == nil {
		t.Fatal("x not measured")
	}
	if _, ok := l.hosts["stale"]; ok {
		t.Fatal("a host unseen for a minute stayed")
	}
	if _, ok := l.hosts["n0"]; !ok {
		t.Fatal("a name went while a host unseen for a minute was there")
	}
	for i := range 5 {
		if l.Begin(fmt.Sprintf("x%d", i), later) == nil {
			t.Fatalf("x%d not measured", i)
		}
	}
	for _, h := range []string{"shop", "upload"} {
		if _, ok := l.hosts[h]; !ok {
			t.Errorf("%s went", h)
		}
	}
	uploading.Back()
	if m := l.Measures(later)["upload"]; m.InFlight != 1 {
		t.Errorf("the upload came back to a measure that went: %+v", m)
	}
	uploading.Done(time.Millisecond, false, later)
	if hl := l.hosts["upload"]; hl != nil && hl.open.Load() != 0 {
		t.Errorf("open after Done: %d", hl.open.Load())
	}
}
