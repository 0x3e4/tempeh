package stats

import (
	"testing"
	"time"
)

// A minute kept in the store comes back whole on a new worker, every host's
// and its own, and a decision of it the event log replays counts for the
// day only: the minute has it already. Once unsealed, a late decision
// counts in its minute again.
func TestKeptMinutes(t *testing.T) {
	now := noon(0)
	a := worker(t, t.TempDir(), nil, &now)
	a.TrackHosts(nil, 10)
	early := now.Add(-3 * time.Minute)
	obs := []Observation{
		{Time: early, Host: "shop.example", Action: "allow", Category: "bot", Bot: "Googlebot", Client: "66.249.66.1", Path: "/", Status: 200},
		{Time: early, Host: "shop.example", Action: "block", Category: "scanner", Client: "203.0.113.9", Path: "/.env", Status: 403, Rules: []string{"sensitive-files"}},
		{Time: early, Host: "docs.example", Action: "allow", Category: "browser", Client: "198.51.100.1", Path: "/", Status: 200},
	}
	for _, o := range obs {
		a.Add(o)
	}
	data, ok := a.Minute(early.Unix() / 60)
	if !ok || data == "" {
		t.Fatal("no kept minute")
	}
	if _, ok := a.Minute(now.Unix() / 60); ok {
		t.Error("a minute without requests was kept")
	}

	b := worker(t, t.TempDir(), nil, &now)
	b.TrackHosts(nil, 10)
	if err := b.RestoreMinute(data); err != nil {
		t.Fatal(err)
	}
	for _, o := range obs { // the replay of the event log
		b.Add(o)
	}
	rep := b.Query(time.Hour, time.Minute, 5)
	if rep.Totals["requests"] != 3 || rep.Totals["block"] != 1 || len(rep.Top[Bots]) != 1 || rep.Top[Bots][0].Count != 1 {
		t.Fatalf("restored and replayed: %v %v", rep.Totals, rep.Top[Bots])
	}
	if host, ok := b.QueryHost("shop.example", time.Hour, time.Minute, 5); !ok || host.Totals["requests"] != 2 {
		t.Fatalf("a host's minute: %v %v", ok, host.Totals)
	}
	if all, ok := b.QueryAll("", 5); !ok || all.Totals["requests"] != 3 {
		t.Fatalf("the day counts the replay: %v %v", ok, all.Totals)
	}
	b.Unseal()
	b.Add(obs[0]) // a late decision from another worker
	if rep := b.Query(time.Hour, time.Minute, 5); rep.Totals["requests"] != 4 {
		t.Errorf("after unseal: %v", rep.Totals)
	}
	// One already counted here, one past the retention or not readable, is
	// left alone or refused.
	if err := b.RestoreMinute(data); err != nil {
		t.Fatal(err)
	}
	if rep := b.Query(time.Hour, time.Minute, 5); rep.Totals["requests"] != 4 {
		t.Errorf("restored over a counted minute: %v", rep.Totals)
	}
	if b.RestoreMinute("not base64!") == nil || b.RestoreMinute("aGVsbG8=") == nil {
		t.Error("a minute that does not read")
	}
}

// The waiting room's figures: let in, turned away, how long those let in
// from the queue waited (on average a step), the most waiting at once;
// for every host and the host's own, and kept with the minute.
func TestRoomFigures(t *testing.T) {
	now := noon(0)
	a := worker(t, t.TempDir(), nil, &now)
	a.TrackHosts(nil, 10)
	at := now.Add(-2 * time.Minute)
	for _, o := range []Observation{
		{Time: at, Host: "shop.example", Action: "allow", RoomState: "let_in", RoomWaited: 60},
		{Time: at, Host: "shop.example", Action: "allow", RoomState: "let_in", RoomWaited: 120},
		{Time: at, Host: "shop.example", Action: "allow", RoomState: "let_in"}, // straight in
		{Time: at, Host: "shop.example", Action: "challenge", RoomState: "rejected"},
		{Time: at, Host: "shop.example", Action: "challenge", RoomState: "waiting"},
	} {
		a.Add(o)
	}
	a.RoomWaiting(at, map[string]int64{"shop.example": 40})
	a.RoomWaiting(at.Add(10*time.Second), map[string]int64{"shop.example": 25})
	check := func(name string, rep Report) {
		t.Helper()
		tt := rep.Totals
		if tt["room_let_in"] != 3 || tt["room_turned_away"] != 1 || tt["room_wait_seconds"] != 90 || tt["room_waiting"] != 40 {
			t.Errorf("%s totals %v", name, tt)
		}
	}
	check("every host", a.Query(time.Hour, time.Minute, 10))
	rep, ok := a.QueryHost("shop.example", time.Hour, time.Minute, 10)
	if !ok {
		t.Fatal("no host report")
	}
	check("the host", rep)

	data, ok := a.Minute(at.Unix() / 60)
	if !ok {
		t.Fatal("no kept minute")
	}
	b := worker(t, t.TempDir(), nil, &now)
	b.TrackHosts(nil, 10)
	if err := b.RestoreMinute(data); err != nil {
		t.Fatal(err)
	}
	check("kept", b.Query(time.Hour, time.Minute, 10))
}

// A minute in which only the queues were read is kept too, and the kept
// minute takes the most waiting at once that any worker saw: each reads
// the queues of the hosts it serves.
func TestRoomWaitingKept(t *testing.T) {
	now := noon(0)
	at := now.Add(-2 * time.Minute)
	a := worker(t, t.TempDir(), nil, &now)
	a.TrackHosts(nil, 10)
	a.RoomWaiting(at, map[string]int64{"shop.example": 40})
	own, ok := a.Minute(at.Unix() / 60)
	if !ok {
		t.Fatal("a minute with only the queue read is not kept")
	}
	c := worker(t, t.TempDir(), nil, &now)
	c.TrackHosts(nil, 10)
	c.RoomWaiting(at, map[string]int64{"shop.example": 10, "blog.example": 7})
	if got := c.Query(time.Hour, time.Minute, 10).Totals["room_waiting"]; got != 17 {
		t.Errorf("every host: %d waiting at once, want both rooms' 17", got)
	}
	other, ok := c.Minute(at.Unix() / 60)
	if !ok {
		t.Fatal("no minute of the other worker")
	}
	b := worker(t, t.TempDir(), nil, &now)
	b.TrackHosts(nil, 10)
	if err := b.RestoreMinute(MaxWaiting(other, own)); err != nil {
		t.Fatal(err)
	}
	if got := b.Query(time.Hour, time.Minute, 10).Totals["room_waiting"]; got != 40 {
		t.Errorf("every host: %d waiting at most, want 40", got)
	}
	for host, want := range map[string]uint64{"shop.example": 40, "blog.example": 7} {
		rep, _ := b.QueryHost(host, time.Hour, time.Minute, 10)
		if got := rep.Totals["room_waiting"]; got != want {
			t.Errorf("%s: %d waiting at most, want %d", host, got, want)
		}
	}
	// Another minute's, or what is no kept minute, changes nothing.
	if MaxWaiting(own, "junk") != own {
		t.Error("junk merged")
	}
}

// A minute is kept while late decisions still count in it (another
// worker's, read from the log): what is kept is read under the lock, its
// maps not while a decision writes them. Run with -race.
func TestMinuteKeptWhileCounting(t *testing.T) {
	a := New(time.Hour, 8)
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0)
	a.now = func() time.Time { return base.Add(90 * time.Second) }
	a.TrackHosts([]string{"app.example"}, 4)
	a.Add(Observation{Time: base, Host: "app.example", Action: "allow", Status: 200})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 2000 {
			a.Add(Observation{Time: base, Host: "app.example", Action: "allow", Category: "browser", Status: 200 + i%100,
				Path: "/p", Client: "198.51.100.1", UpstreamMS: 10})
		}
	}()
	for range 200 {
		if _, ok := a.Minute(base.Unix() / 60); !ok {
			t.Fatal("minute not kept")
		}
	}
	<-done
}
