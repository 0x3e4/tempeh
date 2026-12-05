package stats

import (
	"strconv"
	"testing"
	"time"
)

// The window before the last one comes from the minutes that left the
// retention, kept without their tables; it says when counting began after
// it started, and there is none for a window longer than the retention.
func TestPrevious(t *testing.T) {
	a := New(time.Hour, 8)
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0)
	now := base.Add(59*time.Minute + 30*time.Second)
	a.now = func() time.Time { return now }
	a.TrackHosts([]string{"app.example"}, 4)
	for i := range 60 {
		a.Add(Observation{Time: base.Add(time.Duration(i) * time.Minute), Host: "app.example", Action: "allow", Status: 200,
			UpstreamMS: 10, Path: "/", PageView: true, Category: "browser"})
	}
	now = base.Add(119*time.Minute + 30*time.Second)
	for i := 60; i < 120; i++ {
		for range 2 {
			a.Add(Observation{Time: base.Add(time.Duration(i) * time.Minute), Host: "app.example", Action: "block", Status: 403})
		}
	}

	p := a.Previous(time.Hour)
	if p == nil || p.Partial {
		t.Fatalf("previous %+v", p)
	}
	if p.Totals["requests"] != 60 || p.Totals["allow"] != 60 || p.Totals["block"] != 0 || p.Totals["page_views"] != 60 {
		t.Errorf("previous totals %v", p.Totals)
	}
	if p.Statuses["2xx"] != 60 || p.Upstream == nil || p.Upstream.Answers != 60 {
		t.Errorf("previous statuses %v, upstream %+v", p.Statuses, p.Upstream)
	}
	if !p.From.Equal(base) || !p.To.Equal(base.Add(time.Hour)) {
		t.Errorf("previous from %v to %v", p.From, p.To)
	}
	// The last window is not in it, and the report's steps have their classes.
	rep := a.Query(time.Hour, 10*time.Minute, 10)
	if rep.Totals["requests"] != 120 {
		t.Errorf("last window %v", rep.Totals)
	}
	var classes uint64
	for _, pt := range rep.Series {
		classes += pt.Statuses["4xx"]
	}
	if classes != 120 {
		t.Errorf("4xx in the steps: %d", classes)
	}
	if hp := a.PreviousHost("app.example", time.Hour); hp == nil || hp.Totals["requests"] != 60 {
		t.Errorf("host previous %+v", hp)
	}
	if a.PreviousHost("other.example", time.Hour) != nil {
		t.Error("previous of a host without stats")
	}
	if a.Previous(2*time.Hour) != nil {
		t.Error("a previous window past the minutes kept")
	}
	// Half an hour: both windows still in the minutes.
	if p := a.Previous(30 * time.Minute); p == nil || p.Totals["requests"] != 60 {
		t.Errorf("previous half hour %+v", p)
	}

	// Counting began within it: partial.
	b := New(time.Hour, 8)
	b.now = a.now
	b.Add(Observation{Time: now, Action: "allow", Status: 200})
	if p := b.Previous(time.Hour); p == nil || !p.Partial {
		t.Errorf("previous of a fresh start %+v", p)
	}
}

// A minute put back from the store into a slot with an older one keeps
// that one for the window before; counting began with that one, so the
// window before is partial.
func TestPreviousRestore(t *testing.T) {
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0)
	src := New(time.Hour, 8)
	now := base.Add(60*time.Minute + 30*time.Second)
	src.now = func() time.Time { return now }
	src.Add(Observation{Time: base.Add(60 * time.Minute), Action: "allow", Status: 200})
	data, ok := src.Minute(base.Unix()/60 + 60)
	if !ok {
		t.Fatal("not kept")
	}

	a := New(time.Hour, 8)
	a.now = func() time.Time { return base.Add(30 * time.Second) }
	a.Add(Observation{Time: base, Action: "block", Status: 403}) // the slot's minute before
	a.now = src.now
	if err := a.RestoreMinute(data); err != nil {
		t.Fatal(err)
	}
	if p := a.Previous(time.Hour); p == nil || p.Totals["block"] != 1 || !p.Partial {
		t.Errorf("previous %+v", p)
	}
	if r := a.Query(time.Hour, time.Minute, 5); r.Totals["allow"] != 1 {
		t.Errorf("restored %v", r.Totals)
	}
}

// A minute from the store keeps the status classes alone and a bounded
// number of actions and categories: it is another worker's writing, kept
// for two retention periods, and each step of a report copies its classes.
func TestKeptMinuteBounded(t *testing.T) {
	m := minuteJSON{Minute: 1, Statuses: map[string]uint64{"2xx": 3, "4xx": 1}, Actions: map[string]uint64{}, Categories: map[string]uint64{}}
	for i := range 1000 {
		k := strconv.Itoa(i)
		m.Statuses["x"+k], m.Actions["a"+k], m.Categories["c"+k] = 1, 1, 1
	}
	b := m.bucket(8)
	if len(b.statuses) != 2 || b.statuses["2xx"] != 3 || len(b.actions) > maxKinds || len(b.categories) > maxKinds {
		t.Errorf("kept %d statuses, %d actions, %d categories", len(b.statuses), len(b.actions), len(b.categories))
	}
	if held(nil, 4) == nil || classes(nil) == nil {
		t.Error("a nil map")
	}
}
