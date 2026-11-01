package stats

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSavedInReport(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	a := New(time.Hour, 8)
	a.now = func() time.Time { return now }
	a.TrackHosts(nil, 2)
	a.Add(Observation{Time: now, Action: "allow", Host: "app.example", ResponseBytes: 700})
	a.Add(Observation{Time: now, Action: "block", Host: "app.example", Saved: true, SavedBytes: 300})
	a.Add(Observation{Time: now, Action: "block", Host: "shop.example", Saved: true})

	rep := a.Query(time.Hour, time.Minute, 5)
	if rep.Totals["response_bytes"] != 700 || rep.Totals["saved_requests"] != 2 || rep.Totals["saved_bytes"] != 300 {
		t.Errorf("totals: %v", rep.Totals)
	}
	last := rep.Series[len(rep.Series)-1]
	if last.ResponseBytes != 700 || last.SavedRequests != 2 || last.SavedBytes != 300 {
		t.Errorf("point: %+v", last)
	}
	if one, _ := a.QueryHost("shop.example", time.Hour, time.Minute, 5); one.Totals["saved_requests"] != 1 || one.Totals["saved_bytes"] != 0 {
		t.Errorf("host: %v", one.Totals)
	}
}

// worker is an Aggregator with a clock the test moves.
type worker struct {
	*Aggregator
	now *time.Time
}

func start(t *testing.T, file string, now *time.Time) worker {
	t.Helper()
	a := New(time.Hour, 8)
	a.now = func() time.Time { return *now }
	a.TrackHosts(nil, 2)
	if err := a.OpenLifetime(file); err != nil {
		t.Fatal(err)
	}
	return worker{a, now}
}

func kept(at time.Time, bytes int64, own bool) Observation {
	return Observation{Time: at, Action: "block", Host: "app.example", Saved: true, SavedBytes: bytes, Own: own}
}

func TestLifetimeSurvivesARestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "saved.json")
	first := time.Unix(1_700_000_000, 0)
	now := first

	a := start(t, file, &now)
	since := a.Saved().Since
	a.Add(kept(now, 100, true))
	a.Add(Observation{Time: now, Action: "allow", ResponseBytes: 999, Own: true})
	if err := a.ShareLifetime("", nil); err != nil {
		t.Fatal(err)
	}
	// After the last write, so only the event log still knows about it.
	later := now.Add(30 * time.Second)
	now = later.Add(time.Second)
	a.Add(kept(later, 10, true))

	// The restart restores the log: what the file counted is not counted
	// twice, and what it missed comes back.
	now = now.Add(time.Minute)
	b := start(t, file, &now)
	b.Add(kept(first, 100, true))
	b.Add(kept(later, 10, true))
	got := b.Saved()
	if got.Requests != 2 || got.Bytes != 110 || !got.Since.Equal(since) {
		t.Errorf("after the restart: %+v", got)
	}
	// Outside the retention, the total goes on.
	now = now.Add(48 * time.Hour)
	b.Add(kept(now, 5, true))
	if got := b.Saved(); got.Requests != 3 || got.Bytes != 115 {
		t.Errorf("later: %+v", got)
	}
}

func TestLifetimeBadFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "saved.json")
	os.WriteFile(file, []byte("not json"), 0o600)
	now := time.Unix(1_700_000_000, 0)
	a := New(time.Hour, 8)
	a.now = func() time.Time { return now }
	if err := a.OpenLifetime(file); err == nil {
		t.Error("a broken file went unnoticed")
	}
	a.Add(Observation{Time: now, Saved: true, SavedBytes: 7, Own: true})
	if got := a.Saved(); got == nil || got.Requests != 1 {
		t.Errorf("the total did not start over: %+v", got)
	}
}

// Workers on one data directory add up their files, and every worker shows
// the same sum, whenever it joined.
func TestLifetimeWorkersOnOneDirectory(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_700_000_000, 0)
	x, y := start(t, filepath.Join(dir, "saved.a.json"), &now), start(t, filepath.Join(dir, "saved.b.json"), &now)
	seen := func(o Observation) { // every worker sees every decision
		x.Add(o)
		o.Own = false
		y.Add(o)
	}
	seen(kept(now, 100, true))
	seen(kept(now, 100, true))
	now = now.Add(time.Hour)
	y.Add(kept(now, 30, true))
	share := func(w worker, node string) {
		t.Helper()
		if err := w.ShareLifetime(node, nil); err != nil {
			t.Fatal(err)
		}
	}
	share(x, "a")
	share(y, "b")
	share(x, "a")
	for _, w := range []worker{x, y} {
		if got := w.Saved(); got.Requests != 3 || got.Bytes != 230 {
			t.Errorf("sum: %+v", got)
		}
	}
	// A worker joining now adds nothing and shows the same.
	z := start(t, filepath.Join(dir, "saved.c.json"), &now)
	share(z, "c")
	got := z.Saved()
	if got.Requests != 3 || got.Bytes != 230 {
		t.Errorf("the new worker: %+v", got)
	}
	if want := x.Saved().Since; !got.Since.Equal(want) {
		t.Errorf("since %v, want the earliest %v", got.Since, want)
	}
	// A worker's own total isn't read back as somebody else's.
	share(z, "c")
	if got := z.Saved(); got.Requests != 3 {
		t.Errorf("counted twice: %+v", got)
	}
	// Going from no name to a name keeps what the old file holds.
	old, _ := json.Marshal(Lifetime{Since: time.Unix(1_600_000_000, 0), Requests: 5, Bytes: 50})
	os.WriteFile(filepath.Join(dir, "saved.json"), old, 0o600)
	share(z, "c")
	if got := z.Saved(); got.Requests != 8 || got.Bytes != 280 {
		t.Errorf("with the old file: %+v", got)
	}
}

type fakeStore struct {
	fields map[string]string
	down   bool
	puts   int
}

func (f *fakeStore) Load() (map[string]string, int64, error) {
	if f.down {
		return nil, 0, errors.New("down")
	}
	return f.fields, 1, nil
}

func (f *fakeStore) Put(pairs ...string) error {
	if f.down {
		return errors.New("down")
	}
	f.puts++
	for i := 0; i < len(pairs); i += 2 {
		f.fields[pairs[i]] = pairs[i+1]
	}
	return nil
}

// Workers on different hosts have nothing but the store in common.
func TestLifetimeStore(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	store := &fakeStore{fields: map[string]string{"broken": "not json"}}
	fileA := filepath.Join(t.TempDir(), "saved.a.json")
	x, y := start(t, fileA, &now), start(t, filepath.Join(t.TempDir(), "saved.b.json"), &now)

	x.Add(kept(now, 100, true))
	y.Add(kept(now, 30, true))
	y.Add(kept(now, 100, false)) // x's, seen in the stream
	now = now.Add(time.Second)
	for range 2 {
		if err := x.ShareLifetime("a", store); err != nil {
			t.Fatal(err)
		}
		if err := y.ShareLifetime("b", store); err != nil {
			t.Fatal(err)
		}
	}
	for _, w := range []worker{x, y} {
		if got := w.Saved(); got.Requests != 2 || got.Bytes != 130 {
			t.Errorf("sum: %+v", got)
		}
	}
	if store.puts != 2 {
		t.Errorf("%d writes for nothing new", store.puts)
	}

	// Redis down: the worker goes on, and nothing is lost.
	store.down = true
	x.Add(kept(now, 7, true))
	if err := x.ShareLifetime("a", store); err == nil {
		t.Error("the outage went unnoticed")
	}
	if got := x.Saved(); got.Requests != 3 || got.Bytes != 137 {
		t.Errorf("during the outage: %+v", got)
	}
	store.down = false
	x.ShareLifetime("a", store)
	y.ShareLifetime("b", store)
	if got := y.Saved(); got.Requests != 3 || got.Bytes != 137 {
		t.Errorf("after the outage: %+v", got)
	}

	// Redis back without its data: the workers give it their totals again.
	store.fields = map[string]string{}
	x.ShareLifetime("a", store)
	y.ShareLifetime("b", store)
	if len(store.fields) != 2 {
		t.Errorf("not given back: %v", store.fields)
	}

	// A worker that lost its file gets its total back, and restoring the
	// event log doesn't count it again.
	os.Remove(fileA)
	now = now.Add(time.Minute)
	z := start(t, fileA, &now)
	z.ShareLifetime("a", store)
	z.Add(kept(time.Unix(1_700_000_000, 0), 100, true))
	if got := z.Saved(); got.Requests != 3 || got.Bytes != 137 {
		t.Errorf("after losing the file: %+v", got)
	}
	data, err := os.ReadFile(fileA)
	if err != nil || len(data) == 0 {
		t.Errorf("file not written again: %v", err)
	}
}
