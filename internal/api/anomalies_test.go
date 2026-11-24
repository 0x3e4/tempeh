package api

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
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

// A card's line is the last hour of its metric, a minute without requests
// a 0, and what tempeh stops is read from the last five minutes.
func TestSpark(t *testing.T) {
	now := int64(30_000_000)
	kept := map[int64]learn.Minute{
		now - 60: {All: learn.Counts{Requests: 7}},
		now - 3:  {All: learn.Counts{Requests: 100, Blocked: 90}, Routes: map[string]learn.Counts{"/login": {Requests: 80, Blocked: 80}}},
		now - 1:  {All: learn.Counts{Requests: 100, Blocked: 60}, Routes: map[string]learn.Counts{"/login": {Requests: 70, Blocked: 20}}},
		now:      {All: learn.Counts{Requests: 999}}, // not over: not drawn
	}
	spark, stopped := sparkOf(kept, now, learn.Anomaly{Metric: learn.Requests})
	if len(spark) != sparkMinutes || spark[0] != 7 || spark[57] != 100 || spark[58] != 0 || spark[59] != 100 {
		t.Fatalf("spark: %v", spark)
	}
	if stopped == nil || *stopped != 0.75 {
		t.Errorf("stopped: %v", stopped)
	}
	spark, stopped = sparkOf(kept, now, learn.Anomaly{Route: "/login", Metric: learn.Requests})
	if spark[57] != 80 || spark[0] != 0 || stopped == nil || *stopped != 100.0/150 {
		t.Errorf("a route: %v %v", spark, stopped)
	}
	if _, stopped := sparkOf(kept, now+100, learn.Anomaly{Metric: learn.Requests}); stopped != nil {
		t.Errorf("no requests, yet a share: %v", *stopped)
	}
}

// A suggestion added as a rule says so, with its mode and hits; the
// anomaly it was made from names it.
func TestSuggestionAdded(t *testing.T) {
	e := setup(t)
	e.a.Config().PoliciesDir = filepath.Join(t.TempDir(), "policies")
	e.a.Edge.Learn = learn.New(learn.Config{})
	now := record(e)
	var got Patterns
	if e.call("GET", "/v1/patterns", "reader", nil, &got); len(got.Suggestions) != 1 || got.Suggestions[0].Rule != nil {
		t.Fatalf("before: %+v", got.Suggestions)
	}
	an := learn.Anomaly{ID: "abc-1", Host: "shop.example.com", Start: now.Add(-5 * time.Minute), Last: now}
	s := e.a.anomalySuggestions(an, now)
	if len(s) != 1 || !strings.Contains(s[0].YAML, `tags: ["anomaly:abc-1"]`) {
		t.Fatalf("the anomaly's suggestion: %+v", s)
	}
	if code := e.call("POST", "/v1/policies", "admin", []byte(s[0].YAML), nil); code != 201 {
		t.Fatalf("add: %d", code)
	}
	made := e.a.rulesByAnomaly()["abc-1"]
	if len(made) != 1 || made[0].ID != s[0].ID || made[0].Mode != engine.ModeShadow || made[0].Action != engine.ActionBlock {
		t.Fatalf("the rules made from the anomaly: %+v", made)
	}
	var list Anomalies
	if e.call("GET", "/v1/anomalies", "reader", nil, &list); list.Added[s[0].ID].Mode != engine.ModeShadow {
		t.Errorf("added: %+v", list.Added)
	}
	ss := e.a.suggested(s)
	if ss[0].Rule == nil || ss[0].Rule.ID != s[0].ID || ss[0].Rule.Mode != engine.ModeShadow {
		t.Errorf("the anomaly's suggestion after: %+v", ss[0].Rule)
	}
	// The anomaly's rule holds on its host: the last hour's, on every host,
	// is another. Its patterns are cached a minute; the rule's state is not.
	if e.call("GET", "/v1/patterns", "reader", nil, &got); len(got.Suggestions) != 1 || got.Suggestions[0].Rule != nil {
		t.Fatalf("the pattern of every host: %+v", got.Suggestions)
	}
	if code := e.call("POST", "/v1/policies", "admin", []byte(got.Suggestions[0].YAML), nil); code != 201 {
		t.Fatalf("add: %d", code)
	}
	if e.call("GET", "/v1/patterns", "reader", nil, &got); len(got.Suggestions) != 1 || got.Suggestions[0].Rule == nil || got.Suggestions[0].Rule.Hits != 0 {
		t.Errorf("the pattern after: %+v", got.Suggestions)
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
