package cost

import (
	"fmt"
	"testing"
	"time"
)

func TestTemplate(t *testing.T) {
	for in, want := range map[string]string{
		"/":                                "/",
		"/blog/launch":                     "/blog/launch",
		"/alice/shop/blame/74b95be/go.mod": "/alice/shop/blame/:id/go.mod",
		"/issues/1042":                     "/issues/:id",
		"/u/550e8400-e29b-41d4-a716-446655440000/avatar": "/u/:id/avatar",
		"/reset/aZ3kP9qL2mX8vN4bT7":                      "/reset/:id",
		"/cafe/beef":                                     "/cafe/beef", // words, not ids
		"/a/b/c/d/e/f/g/h/i/j":                           "/a/b/c/d/e/f/g/h/…",
	} {
		if got := Template(in); got != want {
			t.Errorf("Template(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTable(t *testing.T) {
	tb, err := NewTable(1, []Route{
		{Host: "git.example.com", Path: "/*/*/blame/**", Cost: 25},
		{Path: "/search", Cost: 10},
		{Host: "*.example.org", Path: "/*.php", Cost: 5},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host, path string
		cost       int
		ok         bool
	}{
		{"git.example.com", "/alice/shop/blame/main/go.mod", 25, true},
		{"git.example.com", "/alice/shop/blame", 25, true}, // ** includes none
		{"git.example.com", "/alice/blame/x", 0, false},
		{"other.example.com", "/alice/shop/blame/main/go.mod", 0, false},
		{"shop.example.com", "/search", 10, true},
		{"shop.example.com", "/search/more", 0, false},
		{"a.example.org", "/index.php", 5, true},
		{"example.org", "/index.php", 5, true},
		{"example.org", "/x/index.php", 0, false},
	} {
		if cost, ok := tb.Fixed(c.host, c.path); cost != c.cost || ok != c.ok {
			t.Errorf("%s%s: %d %v", c.host, c.path, cost, ok)
		}
	}
	for _, bad := range [][]Route{{{Path: "search", Cost: 1}}, {{Path: "/a", Cost: 0}}, {{Path: "/**/a", Cost: 1}}, {{Path: "/[", Cost: 1}}} {
		if _, err := NewTable(1, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, err := NewTable(0, nil); err == nil {
		t.Error("default 0 accepted")
	}
}

func TestLearner(t *testing.T) {
	l := NewLearner(10, 100)
	ms := time.Millisecond
	if c := l.Observe("h", "/", 5*ms); c != 0 {
		t.Fatalf("a new host has no measure yet: %d", c)
	}
	for range hostWarm {
		l.Observe("h", "/", 5*ms)
	}
	if c := l.Observe("h", "/", 5*ms); c != 1 {
		t.Fatalf("a typical request: %d", c)
	}
	if c := l.Observe("h", "/blame/:id", 100*ms); c < 15 || c > 25 {
		t.Fatalf("20 times as slow: %d", c)
	}
	if c := l.Observe("h", "/", 10*time.Second); c != learnedMax {
		t.Fatalf("capped: %d", c)
	}
	if _, ok := l.Expected("h", "/blame/:id"); ok {
		t.Fatal("a route with one answer has an expected cost")
	}
	for range routeWarm {
		l.Observe("h", "/blame/:id", 100*ms)
	}
	if c, ok := l.Expected("h", "/blame/:id"); !ok || c < 15 {
		t.Fatalf("expected: %d %v", c, ok)
	}
	if top := l.Top("h", 5); len(top) != 2 || top[0].Route != "/blame/:id" || top[0].Requests != routeWarm+1 {
		t.Fatalf("top: %+v", top)
	}
}

// Made-up paths can't grow the table past its limit; routes idle for an
// hour make room.
func TestLearnerBounds(t *testing.T) {
	l := NewLearner(2, 100)
	now := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return now }
	for i := range 1000 {
		l.Observe("h", fmt.Sprintf("/r%d", i), time.Millisecond)
	}
	if len(l.routes) != 100 {
		t.Fatalf("%d routes", len(l.routes))
	}
	l.Observe("h2", "/", time.Millisecond)
	if c := l.Observe("h3", "/", time.Millisecond); c != 0 || len(l.hosts) != 2 {
		t.Fatalf("hosts: %d", len(l.hosts))
	}
	now = now.Add(2 * time.Hour)
	l.Observe("h", "/new", time.Millisecond)
	if _, ok := l.routes[routeKey{"h", "/new"}]; !ok || len(l.routes) > 3 {
		t.Fatalf("idle routes not swept: %d", len(l.routes))
	}
}

// A flood of expensive requests doesn't make itself typical: the host's
// typical time is the median of the last hour's minute medians. A host
// that stays slow for good becomes typical again within the hour.
func TestBaselineUnderFlood(t *testing.T) {
	l := NewLearner(10, 1000)
	now := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return now }
	ms := time.Millisecond
	for range 60 { // an hour of ordinary traffic
		now = now.Add(time.Minute)
		for range 100 {
			l.Observe("h", "/page", 5*ms)
		}
	}
	for m := 1; m <= 10; m++ { // ten minutes in which the crawl is 90% of the traffic
		now = now.Add(time.Minute)
		for i := range 1000 {
			d := 100 * ms
			if i%10 == 0 {
				d = 5 * ms
			}
			if c := l.Observe("h", "/blame/:id", d); d == 100*ms && c < 15 {
				t.Fatalf("flood minute %d: the flood made itself cheap (%d)", m, c)
			}
		}
	}
	for range 60 { // an hour later it is simply how the host is
		now = now.Add(time.Minute)
		l.Observe("h", "/blame/:id", 100*ms)
	}
	now = now.Add(time.Minute)
	if c := l.Observe("h", "/blame/:id", 100*ms); c != 1 {
		t.Fatalf("after an hour: %d", c)
	}
}

func TestSize(t *testing.T) {
	l := NewLearner(10, 100)
	if got := l.Size("a.example", "/x"); got != 0 {
		t.Errorf("nothing known: %d", got)
	}
	for range 3 {
		l.Observe("a.example", "/page", 10*time.Millisecond)
		l.ObserveSize("a.example", "/page", 200, 90_000)
		l.Observe("a.example", "/nope", 10*time.Millisecond)
		l.ObserveSize("a.example", "/nope", 404, 500)
	}
	if got := l.Size("a.example", "/page"); got != 90_000 {
		t.Errorf("a known route: %d", got)
	}
	// A path nobody asked for yet costs what unknown paths cost, not the
	// mean of everything: a scanner's guess gets the 404 page.
	if got := l.Size("a.example", "/wp-login.php"); got != 500 {
		t.Errorf("an unknown route: %d", got)
	}
	if got := l.Size("b.example", "/page"); got != 0 {
		t.Errorf("another host: %d", got)
	}
	// Hosts and routes Observe hasn't seen take no memory.
	l.ObserveSize("c.example", "/x", 404, 1)
	if len(l.hosts) != 1 || len(l.routes) != 2 {
		t.Errorf("%d hosts, %d routes", len(l.hosts), len(l.routes))
	}
}
