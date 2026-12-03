package stats

import (
	"errors"
	"fmt"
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

const day = 24 * time.Hour

// worker is an Aggregator with a clock the test moves.
func worker(t *testing.T, dir string, store HistoryStore, now *time.Time) *Aggregator {
	t.Helper()
	a := New(time.Hour, 8)
	a.now = func() time.Time { return *now }
	a.TrackHosts(nil, 4)
	if err := a.OpenHistory(dir, store); err != nil {
		t.Fatal(err)
	}
	return a
}

func seen(at time.Time, action string, saved int64) Observation {
	return Observation{Time: at, Action: action, ShadowAction: action, Host: "app.example", Client: "198.51.100.1", Path: "/x",
		Category: "script", Status: 403, Rules: []string{"rule-1"}, Saved: action == "block", SavedBytes: saved, ResponseBytes: 10, Country: "AT"}
}

func noon(n int) time.Time { return time.Unix(int64(19000+n)*86400+12*3600, 0).UTC() }

// Days outlive the retention, the window=all answers from them.
func TestQueryAll(t *testing.T) {
	now := noon(0)
	a := worker(t, t.TempDir(), nil, &now)
	a.Add(seen(now, "block", 100))
	a.Add(seen(now, "allow", 0))
	now = noon(3) // days with nothing in between stay in the series
	a.Add(seen(now, "block", 5))

	rep, ok := a.QueryAll("", 5)
	if !ok || rep.Totals["requests"] != 3 || rep.Totals["block"] != 2 || rep.Totals["saved_bytes"] != 105 || rep.Totals["saved_requests"] != 2 {
		t.Fatalf("totals: %v %v", ok, rep.Totals)
	}
	if rep.Step != "24h0m0s" || len(rep.Series) != 4 || rep.Series[1].Requests != 0 || rep.Series[3].Block != 1 {
		t.Errorf("series %s: %+v", rep.Step, rep.Series)
	}
	if len(rep.Countries) != 1 || rep.Countries[0] != (KV{"AT", 3}) { // every country, over the days
		t.Errorf("countries %+v", rep.Countries)
	}
	if len(rep.Top[Rules]) != 1 || rep.Top[Rules][0].Count != 3 || len(rep.Categories) != 1 || len(rep.Statuses) != 1 {
		t.Errorf("tables: %v %v %v", rep.Top[Rules], rep.Categories, rep.Statuses)
	}
	// The minute buckets long forgot.
	if recent := a.Query(time.Hour, time.Minute, 5); recent.Totals["requests"] != 1 {
		t.Errorf("recent: %v", recent.Totals)
	}
	// A host has its counts, not the tables.
	one, ok := a.QueryAll("app.example", 5)
	if !ok || one.Totals["requests"] != 3 || len(one.Top[Rules]) != 0 || one.Top[Rules] == nil {
		t.Errorf("host: %v %v %v", ok, one.Totals, one.Top[Rules])
	}
	if _, ok := a.QueryAll("other.example", 5); ok {
		t.Error("a host no day knows")
	}
	if got := a.HostRequestsAll(); got["app.example"] != 3 {
		t.Errorf("host requests: %v", got)
	}
	if got := a.Saved(); got.Requests != 2 || got.Bytes != 105 || !got.Since.Equal(time.Unix(19000*86400, 0)) {
		t.Errorf("saved: %+v", got)
	}
}

// Logins add up per endpoint over any window and over the days, failed
// ones and the accounts they tried with too; every endpoint is listed, not
// only the top n.
func TestLogins(t *testing.T) {
	now := noon(0)
	a := worker(t, t.TempDir(), nil, &now)
	try := func(endpoint, account string, failed bool) {
		a.Add(Observation{Time: now, Action: "allow", Host: "id.example.com", Path: "/login", Status: 200,
			Login: endpoint, LoginFailed: failed, LoginAccount: account})
	}
	for i := range 6 {
		try("id.example.com/login", "acct-victim", i < 5)
	}
	now = noon(1)
	try("id.example.com/login", "acct-victim", true)
	for i := range 4 {
		try(fmt.Sprintf("id.example.com/sso%d", i), "acct-other", false)
	}
	a.Add(Observation{Time: now, Action: "allow", Host: "id.example.com", Path: "/", Status: 200})

	recent := a.Query(time.Hour, time.Minute, 2)
	if got := recent.Top[Logins]; len(got) != 5 {
		t.Errorf("the last hour's login endpoints, all of them: %+v", got)
	}
	all, _ := a.QueryAll("", 2)
	count := func(kv []KV, key string) uint64 {
		for _, e := range kv {
			if e.Key == key {
				return e.Count
			}
		}
		return 0
	}
	if n := count(all.Top[Logins], "id.example.com/login"); n != 7 {
		t.Errorf("tries over the days: %d", n)
	}
	if n := count(all.Top[LoginFailures], "id.example.com/login"); n != 6 {
		t.Errorf("failed tries over the days: %d", n)
	}
	if got := all.Top[LoginAccounts]; len(got) != 1 || got[0] != (KV{Key: "acct-victim", Count: 6}) {
		t.Errorf("accounts of failed tries: %+v", got)
	}
	if len(all.Top[Logins]) != 5 {
		t.Errorf("every endpoint over the days: %+v", all.Top[Logins])
	}
}

func TestQueryAllWeeks(t *testing.T) {
	now := noon(0)
	a := worker(t, "", nil, &now)
	a.Add(seen(now, "block", 1))
	now = noon(200)
	a.Add(seen(now, "block", 1))
	rep, _ := a.QueryAll("", 5)
	if rep.Step != "168h0m0s" || len(rep.Series) != 29 || rep.Totals["requests"] != 2 {
		t.Errorf("%s: %d points, %v", rep.Step, len(rep.Series), rep.Totals)
	}
}

func TestNoHistory(t *testing.T) {
	a := New(time.Hour, 8)
	a.Add(seen(time.Now(), "block", 1)) // no OpenHistory: no days
	if _, ok := a.QueryAll("", 5); ok {
		t.Error("days out of nowhere")
	}
	if a.Saved() != nil || !a.HistoryEmpty() || a.ShareHistory(nil) != nil {
		t.Error("days out of nowhere")
	}
}

func TestHistorySurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	first, now := noon(0), noon(0)
	a := worker(t, dir, nil, &now)
	a.Add(seen(first, "block", 100))
	now = first.Add(time.Minute)
	if err := a.ShareHistory(nil); err != nil {
		t.Fatal(err)
	}
	// After the last write, so only the event log still knows about it.
	later := now.Add(time.Second)
	a.Add(seen(later, "block", 10))
	now = later.Add(time.Minute)

	// The restart restores the log: what the file counted is not counted
	// twice, and what it missed comes back.
	b := worker(t, dir, nil, &now)
	if b.HistoryEmpty() {
		t.Fatal("nothing read back")
	}
	b.Add(seen(first, "block", 100))
	b.Add(seen(later, "block", 10))
	if got := b.Saved(); got.Requests != 2 || got.Bytes != 110 {
		t.Errorf("after the restart: %+v", got)
	}
	// Later than the retention, the total goes on.
	now = noon(5)
	b.Add(seen(now, "block", 5))
	if got := b.Saved(); got.Requests != 3 || got.Bytes != 115 {
		t.Errorf("later: %+v", got)
	}
}

func TestHistoryBadFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "2026-01-02.json"), []byte("not json"), 0o600)
	os.WriteFile(filepath.Join(dir, "notes.json"), []byte("{}"), 0o600)
	now := noon(0)
	a := New(time.Hour, 8)
	a.now = func() time.Time { return now }
	if err := a.OpenHistory(dir, nil); err == nil {
		t.Error("a broken file went unnoticed")
	}
	a.Add(seen(now, "block", 1))
	if got := a.Saved(); got.Requests != 1 {
		t.Errorf("%+v", got)
	}
}

// Workers on one data directory see the same decisions and leave one file
// per day; nothing doubles, and whoever saw more wins.
func TestHistoryWorkersShareADirectory(t *testing.T) {
	dir := t.TempDir()
	now := noon(0)
	x, y := worker(t, dir, nil, &now), worker(t, dir, nil, &now)
	both := func(o Observation) {
		x.Add(o)
		y.Add(o)
	}
	both(seen(now, "block", 100))
	both(seen(now, "block", 100))
	x.Add(seen(now, "block", 100)) // y wasn't running for this one
	now = noon(1)
	both(seen(now, "block", 1))
	x.ShareHistory(nil)
	y.ShareHistory(nil)
	x.ShareHistory(nil)
	y.ShareHistory(nil)
	for name, w := range map[string]*Aggregator{"x": x, "y": y} {
		if got := w.Saved(); got.Requests != 4 || got.Bytes != 301 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A worker joining now finds the days.
	z := worker(t, dir, nil, &now)
	if got := z.Saved(); got.Requests != 4 {
		t.Errorf("the new worker: %+v", got)
	}
	names, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(names) != 2 {
		t.Errorf("files: %v", names)
	}
}

type fakeStore struct {
	fields map[string]string
	ver    int64
	down   bool
	puts   int
}

func (f *fakeStore) Load() (map[string]string, int64, error) {
	if f.down {
		return nil, 0, errors.New("down")
	}
	return f.fields, f.ver, nil
}

func (f *fakeStore) Version() (int64, error) {
	if f.down {
		return 0, errors.New("down")
	}
	return f.ver, nil
}

func (f *fakeStore) Put(pairs ...string) error {
	if f.down {
		return errors.New("down")
	}
	f.puts++
	f.ver++
	for i := 0; i < len(pairs); i += 2 {
		f.fields[pairs[i]] = pairs[i+1]
	}
	return nil
}

// Workers on different hosts have nothing but the store in common.
func TestHistoryStore(t *testing.T) {
	store := &fakeStore{fields: map[string]string{"nonsense": "x", "2020-01-01": "not json"}}
	now := noon(0)
	x := worker(t, t.TempDir(), store, &now)
	x.Add(seen(now, "block", 100))

	x.ShareHistory(store)
	if store.puts != 0 {
		t.Error("a day still open went to the store")
	}
	now = noon(1)
	x.ShareHistory(store)
	puts := store.puts
	if puts != 1 {
		t.Fatalf("closed day: %d writes", puts)
	}
	x.ShareHistory(store)
	if store.puts != puts {
		t.Error("written again for nothing")
	}
	// A worker on another host, or one that lost its directory.
	y := worker(t, t.TempDir(), store, &now)
	if got := y.Saved(); got.Requests != 1 || got.Bytes != 100 {
		t.Errorf("from the store: %+v", got)
	}

	// Down: the worker goes on and catches up.
	store.down = true
	x.Add(seen(now, "block", 7))
	now = noon(2)
	if err := x.ShareHistory(store); err == nil {
		t.Error("the outage went unnoticed")
	}
	if got := x.Saved(); got.Requests != 2 {
		t.Errorf("during the outage: %+v", got)
	}
	store.down = false
	x.ShareHistory(store)
	y.ShareHistory(store)
	if got := y.Saved(); got.Requests != 2 || got.Bytes != 107 {
		t.Errorf("after the outage: %+v", got)
	}

	// Back without its data: the workers give the days back.
	store.fields, store.ver = map[string]string{}, 0
	x.hist.shared = map[int64]uint64{}
	x.ShareHistory(store)
	if len(store.fields) != 2 {
		t.Errorf("not given back: %d days", len(store.fields))
	}
}

// A day's tables shrink when it closes.
func TestDayTrim(t *testing.T) {
	now := noon(0)
	a := worker(t, "", nil, &now)
	for i := range 20 {
		o := seen(now, "allow", 0)
		o.Client = fmt.Sprintf("198.51.100.%d", i)
		a.Add(o)
	}
	if got := len(a.hist.days[dayNumber(now)].Top[Clients]); got != 20 {
		t.Fatalf("open day: %d", got)
	}
	now = noon(1)
	a.ShareHistory(nil)
	if got := len(a.hist.days[dayNumber(noon(0))].Top[Clients]); got != 8 {
		t.Errorf("closed day: %d", got)
	}
	_ = day
}

// A closed day keeps every country with its true count, though its tables
// are trimmed to the busiest; a day written before the exact counts falls
// back to its table.
func TestDayCountriesExact(t *testing.T) {
	now := noon(0)
	dir := t.TempDir()
	a := worker(t, dir, nil, &now) // tables of 8, 32 while the day is open
	for i := range 50 {
		o := seen(now, "allow", 0)
		o.Country = fmt.Sprintf("C%d", i%10) + string(rune('A'+i/10)) // 50 codes, once each
		a.Add(o)
	}
	now = noon(1) // the day closes and is trimmed
	if err := a.ShareHistory(nil); err != nil {
		t.Fatal(err)
	}
	rep, _ := a.QueryAll("", 5)
	if len(rep.Countries) != 50 || len(rep.Top[Countries]) != 5 {
		t.Fatalf("%d countries, top %d", len(rep.Countries), len(rep.Top[Countries]))
	}
	b := worker(t, dir, nil, &now) // read back from the file
	if rep, _ := b.QueryAll("", 5); len(rep.Countries) != 50 {
		t.Fatalf("read back: %d countries", len(rep.Countries))
	}
}

// The days keep the waiting rooms' figures: let in, turned away, and how
// long those let in from the queue waited, on average a day and over all.
func TestQueryAllRooms(t *testing.T) {
	now := noon(0)
	a := worker(t, t.TempDir(), nil, &now)
	room := func(state string, waited int64) Observation {
		o := seen(now, "allow", 0)
		o.RoomState, o.RoomWaited = state, waited
		return o
	}
	a.Add(room("let_in", 60))
	a.Add(room("rejected", 0))
	now = noon(1)
	a.Add(room("let_in", 180))
	a.Add(room("let_in", 0)) // straight in
	rep, _ := a.QueryAll("", 5)
	if tt := rep.Totals; tt["room_let_in"] != 3 || tt["room_turned_away"] != 1 || tt["room_wait_seconds"] != 120 {
		t.Errorf("totals %v", tt)
	}
	if len(rep.Series) != 2 || rep.Series[0].RoomWaitSeconds != 60 || rep.Series[1].RoomWaitSeconds != 180 {
		t.Errorf("series %+v", rep.Series)
	}
}
