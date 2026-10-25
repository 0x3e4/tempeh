package stats

import (
	"fmt"
	"testing"
	"time"
)

func TestQuery(t *testing.T) {
	a := New(time.Hour, 8)
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0) // start of a minute
	a.now = func() time.Time { return base.Add(4*time.Minute + 30*time.Second) }

	for m := 0; m < 5; m++ {
		ts := base.Add(time.Duration(m) * time.Minute)
		for i := 0; i < 10; i++ {
			a.Add(Observation{Time: ts, Action: "allow", ShadowAction: "allow", Category: "browser", Client: "198.51.100.1", Path: "/", Status: 200})
		}
		a.Add(Observation{Time: ts, Action: "block", ShadowAction: "block", Category: "scanner", Client: "203.0.113.9",
			Path: "/.env", Rules: []string{"sensitive-files"}, Status: 403})
	}
	rep := a.Query(5*time.Minute, time.Minute, 5)
	if rep.Totals["requests"] != 55 || rep.Totals["block"] != 5 || rep.Totals["allow"] != 50 {
		t.Fatalf("totals %v", rep.Totals)
	}
	if len(rep.Series) != 5 || rep.Series[0].Requests != 11 {
		t.Fatalf("series %+v", rep.Series)
	}
	if got := rep.Top[BlockedClients]; len(got) != 1 || got[0].Key != "203.0.113.9" || got[0].Count != 5 {
		t.Errorf("blocked clients %+v", got)
	}
	if got := rep.Top[Rules]; len(got) != 1 || got[0].Count != 5 {
		t.Errorf("rules %+v", got)
	}

	// A 2-minute window only sees the last two buckets.
	if rep := a.Query(2*time.Minute, time.Minute, 5); rep.Totals["requests"] != 22 {
		t.Errorf("2m window: %v", rep.Totals)
	}
	// Coarser steps merge buckets.
	if rep := a.Query(5*time.Minute, 5*time.Minute, 5); rep.Totals["requests"] != 55 {
		t.Errorf("5m step: %v", rep.Totals)
	}
}

// Many distinct values must not grow memory, and a frequent key survives.
func TestTopKBounded(t *testing.T) {
	a := New(time.Minute, 16)
	now := time.Now()
	a.now = func() time.Time { return now }
	for i := 0; i < 50_000; i++ {
		a.Add(Observation{Time: now, Action: "block", Client: fmt.Sprintf("10.0.%d.%d", i/256, i%256), Path: "/x"})
		if i%10 == 0 {
			a.Add(Observation{Time: now, Action: "block", Client: "192.0.2.66", Path: "/x"})
		}
	}
	b := &a.buckets[0]
	if n := len(b.top[Clients].m); n > 16 {
		t.Fatalf("top-k grew to %d", n)
	}
	rep := a.Query(time.Minute, time.Minute, 3)
	if rep.Top[BlockedClients][0].Key != "192.0.2.66" {
		t.Errorf("frequent client lost: %+v", rep.Top[BlockedClients])
	}
}
