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
