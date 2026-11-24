package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/learn"
)

// record puts an attack and good traffic in memory: 100 blocked requests of
// sqlmap on /wp-login.php, 300 good ones of a browser on /cart.
func record(e *env) time.Time {
	now := time.Now()
	for i := 0; i < 300; i++ {
		ev := event(fmt.Sprint("g", i), "203.0.113.1", "/cart", 8447, "allow", 200)
		ev.Request.Headers = map[string]string{"user-agent": "Mozilla/5.0 Chrome/142"}
		ev.Request.Client.UAFamily = "chrome"
		ev.Request.Time = now.Add(-time.Duration(i) * time.Second)
		e.a.Edge.Events.Record(ev)
	}
	for i := 0; i < 100; i++ {
		ev := event(fmt.Sprint("a", i), "198.51.100.7", "/wp-login.php", 14061, "block", 403)
		ev.Request.Client.UAFamily = "sqlmap"
		ev.Request.Time = now.Add(-time.Duration(i) * time.Second)
		e.a.Edge.Events.Record(ev)
	}
	return now
}

func TestPatterns(t *testing.T) {
	e := setup(t)
	e.a.Edge.Learn = learn.New(learn.Config{})
	record(e)
	var got Patterns
	if code := e.call("GET", "/v1/patterns", "reader", nil, &got); code != 200 {
		t.Fatalf("%d", code)
	}
	if got.Targets != 100 || got.GoodOf != 300 || len(got.Suggestions) != 1 {
		t.Fatalf("patterns: %+v", got)
	}
	s := got.Suggestions[0]
	if s.Hits != 100 || s.Stopped != 100 || s.Good != 0 || !strings.Contains(s.YAML, "action: block") {
		t.Errorf("suggestion: %+v", s)
	}
	if code := e.call("GET", "/v1/patterns?window=nope", "reader", nil, nil); code != 400 {
		t.Errorf("a bad window: %d", code)
	}
}

// The rules made for an anomaly hold on its host.
func TestAnomalySuggestions(t *testing.T) {
	e := setup(t)
	e.a.Edge.Learn = learn.New(learn.Config{})
	now := record(e)
	an := learn.Anomaly{Host: "shop.example.com", Start: now.Add(-5 * time.Minute), Last: now}
	got := e.a.anomalySuggestions(an, now)
	if len(got) != 1 || !strings.HasPrefix(got[0].CEL, `req.host_normalized == "shop.example.com"`) {
		t.Fatalf("suggestions: %+v", got)
	}
	if out := e.a.anomalySuggestions(learn.Anomaly{Host: "shop.example.com", Start: now.Add(time.Hour), Last: now.Add(time.Hour)}, now.Add(time.Hour)); len(out) != 0 {
		t.Errorf("outside its time: %+v", out)
	}
}

// A visitor's 404 is no attack: allowed with a low score, it is neither a
// target nor good.
func TestPatternsLeaveErrorsOut(t *testing.T) {
	e := setup(t)
	e.a.Edge.Learn = learn.New(learn.Config{})
	for i := 0; i < 100; i++ {
		ev := event(fmt.Sprint("n", i), "203.0.113.1", fmt.Sprintf("/products/%d", i), 8447, "allow", 404)
		ev.Request.Time = time.Now()
		e.a.Edge.Events.Record(ev)
	}
	var got Patterns
	e.call("GET", "/v1/patterns", "reader", nil, &got)
	if got.Targets != 0 || got.GoodOf != 0 || len(got.Suggestions) != 0 {
		t.Errorf("404s read as an attack: %+v", got)
	}
}

// A request only a shadow rule wanted stopped is a target, but not one
// tempeh stopped.
func TestPatternsShadowIsNotStopped(t *testing.T) {
	e := setup(t)
	e.a.Edge.Learn = learn.New(learn.Config{})
	for i := 0; i < 50; i++ {
		ev := event(fmt.Sprint("s", i), "198.51.100.7", "/wp-login.php", 14061, "allow", 200)
		ev.Decision.ShadowAction = "block"
		ev.Request.Client.UAFamily = "sqlmap"
		ev.Request.Time = time.Now()
		e.a.Edge.Events.Record(ev)
	}
	var got Patterns
	e.call("GET", "/v1/patterns", "reader", nil, &got)
	if len(got.Suggestions) != 1 || got.Suggestions[0].Hits != 50 || got.Suggestions[0].Stopped != 0 {
		t.Errorf("patterns: %+v", got)
	}
}
