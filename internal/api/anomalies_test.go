package api

import (
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/learn"
)

func TestAnomaliesEmpty(t *testing.T) {
	e := setup(t)
	e.a.Edge.Learn = learn.New(learn.Config{})
	var got Anomalies
	if code := e.call("GET", "/v1/anomalies", "reader", nil, &got); code != 200 || got.Open == nil || got.Ended == nil || got.Learning[""].Of != 7 {
		t.Fatalf("%d %+v", code, got)
	}
	if code := e.call("GET", "/v1/anomalies/nope", "reader", nil, nil); code != 404 {
		t.Errorf("an unknown anomaly: %d", code)
	}
}

// The evidence counts the decisions of the anomaly's host, route and time,
// and marks what the host's good traffic never brought.
func TestAnomalyEvidence(t *testing.T) {
	e := setup(t)
	e.a.Edge.Learn = learn.New(learn.Config{})
	at := time.Now().Add(-10 * time.Minute)
	for h := 3; h >= 1; h-- { // AT is known: good requests in three hours
		ev := event("k"+string(rune('0'+h)), "203.0.113.1", "/orders/1", 0, "allow", 200)
		ev.Request.Time = time.Now().Add(-time.Duration(h) * time.Hour)
		ev.Request.Client.Country = "AT"
		e.a.Edge.Learn.Add(edge.LearnSample(&ev))
	}
	for i := 0; i < 6; i++ {
		ev := event("e"+string(rune('0'+i)), "198.51.100.7", "/orders/42", 0, "block", 403)
		ev.Request.Time = at.Add(time.Duration(i) * time.Second)
		if i == 0 {
			ev.Request.Client.Country = "AT"
		} else {
			ev.Request.Client.Country = "BR"
		}
		e.a.Edge.Events.Record(ev)
	}
	other := event("o", "198.51.100.8", "/cart", 0, "block", 403) // another route
	other.Request.Time = at
	e.a.Edge.Events.Record(other)
	an := learn.Anomaly{Host: "shop.example.com", Route: "/orders/:id", Start: at.Add(-time.Minute), Last: at}
	ev := e.a.evidence(an, at)
	if ev.Decisions != 6 || ev.Blocked != 6 {
		t.Fatalf("evidence: %+v", ev)
	}
	top := ev.Top[learn.Country]
	if len(top) != 2 || top[0].Value != "BR" || top[0].Count != 5 || !top[0].New || top[1].New {
		t.Errorf("countries: %+v", top)
	}
}
