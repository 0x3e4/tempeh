package room

import (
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
