package learn

import (
	"fmt"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)

func learner(now time.Time, cfg Config) *Learner {
	l := New(cfg)
	l.now = func() time.Time { return now }
	return l
}

func good(at time.Time) Sample {
	return Sample{Time: at, Host: "shop.example.com", Route: "/cart", Status: 200, Allowed: true, Client: "ip-a",
		Country: "AT", Network: "AS8447", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1", UAFamily: "chrome"}
}

// A value is known once good requests brought it in three hours; bad ones
// teach nothing, however many.
func TestKnownNeedsThreeGoodHours(t *testing.T) {
	l := learner(t0.Add(3*time.Hour), Config{})
	for i := 0; i < 500; i++ { // a burst in one hour
		l.Add(good(t0.Add(time.Duration(i) * time.Second)))
	}
	if l.Known("shop.example.com", Country, "AT") {
		t.Fatal("known after one hour")
	}
	bad := good(t0.Add(time.Hour))
	bad.Country, bad.Allowed = "CN", false
	for h := 1; h <= 5; h++ {
		bad.Time = t0.Add(time.Duration(h) * time.Hour)
		l.Add(bad)
		s := good(t0.Add(time.Duration(h) * time.Hour))
		s.Score = 30 // above GoodBelow: not good either
		s.Country = "RU"
		l.Add(s)
	}
	l.Add(good(t0.Add(time.Hour)))
	if l.Known("shop.example.com", Country, "AT") {
		t.Fatal("known after two hours")
	}
	l.Add(good(t0.Add(2 * time.Hour)))
	ref := good(t0)
	for _, dim := range Dims {
		if !l.Known("shop.example.com", dim, ref.value(dimIndex(dim))) || !l.Known("", dim, ref.value(dimIndex(dim))) {
			t.Errorf("%s not known after three hours", dim)
		}
	}
	if l.Known("shop.example.com", Country, "CN") || l.Known("shop.example.com", Country, "RU") {
		t.Error("a blocked request or a high score taught a country")
	}
}

// Each minute counts what arrived, and how much of it came with values
// tempeh does not know yet.
func TestMinuteCounts(t *testing.T) {
	now := t0.Add(3*time.Hour + 30*time.Second)
	l := learner(now, Config{})
	for h := 0; h < 3; h++ {
		l.Add(good(t0.Add(time.Duration(h) * time.Hour)))
	}
	at := t0.Add(3*time.Hour - time.Minute)
	for i := 0; i < 10; i++ {
		s := good(at)
		s.Client = fmt.Sprint("ip-", i%4)
		if i >= 6 {
			s.Country, s.Status, s.Allowed = "BR", 403, false
		}
		l.Add(s)
	}
	recent := l.Recent("shop.example.com", 5)
	if len(recent) != 1 {
		t.Fatalf("minutes: %+v", recent)
	}
	c := recent[0].All
	if c.Requests != 10 || c.Status4xx != 4 || c.Blocked != 4 || c.Good != 6 || c.Clients != 4 || c.Novel[0] != 4 || c.Novel[1] != 0 {
		t.Errorf("counts: %+v", c)
	}
	if all := l.Recent("", 5); len(all) != 1 || all[0].All.Requests != 10 {
		t.Errorf("every host: %+v", all)
	}
	// The current minute is not over: not yet there.
	l.Add(good(now))
	if got := l.Recent("shop.example.com", 5); len(got) != 1 {
		t.Errorf("the current minute is shown: %d", len(got))
	}
}

// A route gets a series of its own once good requests used it in three
// hours; what an attacker sprays stays under Other, and so do routes past
// MaxRoutes.
func TestRouteSeries(t *testing.T) {
	now := t0.Add(3*time.Hour + 30*time.Second)
	l := learner(now, Config{MaxRoutes: 2})
	for h := 0; h < 3; h++ {
		for _, r := range []string{"/cart", "/login", "/search"} {
			s := good(t0.Add(time.Duration(h) * time.Hour))
			s.Route = r
			l.Add(s)
		}
	}
	at := t0.Add(3*time.Hour - time.Minute)
	for i := 0; i < 50; i++ {
		s := good(at)
		s.Route, s.Status, s.Allowed = fmt.Sprintf("/wp-%d.php", i), 404, false
		l.Add(s)
	}
	s := good(at)
	l.Add(s)
	if got := l.Routes("shop.example.com"); len(got) != 2 || got[0] != "/cart" || got[1] != "/login" {
		t.Fatalf("routes with series: %v", got)
	}
	m := l.Recent("shop.example.com", 5)[0]
	if len(m.Routes) != 2 || m.Routes[Other].Requests != 50 || m.Routes["/cart"].Requests != 1 {
		t.Errorf("routes: %+v", m.Routes)
	}
}

// Hosts past MaxHosts count for every host only.
func TestMaxHosts(t *testing.T) {
	l := learner(t0.Add(time.Minute), Config{MaxHosts: 2})
	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		s := good(t0)
		s.Host = h
		l.Add(s)
	}
	if got := l.Hosts(); len(got) != 2 {
		t.Errorf("hosts: %v", got)
	}
	if all := l.Recent("", 5); len(all) != 1 || all[0].All.Requests != 3 {
		t.Errorf("every host: %+v", all)
	}
}

// A replayed request older than the minutes kept still teaches, but counts
// for no minute.
func TestReplayTeaches(t *testing.T) {
	now := t0.Add(10 * time.Hour)
	l := learner(now, Config{})
	for h := 0; h < 3; h++ {
		l.Add(good(t0.Add(time.Duration(h) * time.Hour)))
	}
	if !l.Known("shop.example.com", Country, "AT") || len(l.Recent("shop.example.com", Minutes)) != 0 {
		t.Error("an old request was not learned, or counted for a minute")
	}
}

// A value no good request brought for Forget is forgotten, and a route
// with it loses its series.
func TestForget(t *testing.T) {
	l := learner(t0, Config{})
	for h := 0; h < 3; h++ {
		l.Add(good(t0.Add(time.Duration(h) * time.Hour)))
	}
	l.now = func() time.Time { return t0.Add(15 * 24 * time.Hour) }
	l.Forget()
	if l.Known("shop.example.com", Country, "AT") || len(l.Routes("shop.example.com")) != 0 {
		t.Error("not forgotten after 15 days")
	}
}

// A full dimension makes room by dropping a value not yet known first, so
// many one-off values cannot push the known ones out.
func TestKnownSurvivesASpray(t *testing.T) {
	l := learner(t0.Add(4*time.Hour), Config{Known: 4})
	for h := 0; h < 3; h++ {
		l.Add(good(t0.Add(time.Duration(h) * time.Hour)))
	}
	for i := 0; i < 100; i++ {
		s := good(t0.Add(3 * time.Hour))
		s.Network = fmt.Sprint("AS", 64500+i)
		l.Add(s)
	}
	if !l.Known("shop.example.com", Network, "AS8447") {
		t.Error("a known network was pushed out by one-offs")
	}
}

func TestSnapshot(t *testing.T) {
	l := learner(t0.Add(4*time.Hour), Config{})
	for h := 0; h < 3; h++ {
		l.Add(good(t0.Add(time.Duration(h) * time.Hour)))
	}
	data, err := l.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	l2 := learner(t0.Add(4*time.Hour), Config{})
	s := good(t0.Add(3 * time.Hour)) // what l2 saw itself: one hour more
	l2.Add(s)
	if err := l2.Restore(data); err != nil {
		t.Fatal(err)
	}
	if !l2.Known("shop.example.com", JA4, s.JA4) || len(l2.Routes("shop.example.com")) != 1 {
		t.Error("the snapshot was not restored")
	}
	if err := l2.Restore([]byte("not gzip")); err == nil {
		t.Error("a broken snapshot was taken")
	}
}

// What counts as good and as suspicious goes by the host's thresholds
// when GoodBelowFor says them, and by GoodBelow where it says nothing.
func TestGoodBelowFor(t *testing.T) {
	l := New(Config{GoodBelow: 25, GoodBelowFor: func(host string) int {
		if host == "shop.example.com" {
			return 10
		}
		return 0
	}})
	shop := Sample{Host: "shop.example.com", Allowed: true, Score: 15, Status: 200}
	blog := Sample{Host: "blog.example.com", Allowed: true, Score: 15, Status: 200}
	if !l.Suspicious(shop) || l.Suspicious(blog) {
		t.Errorf("suspicious: shop %v, blog %v", l.Suspicious(shop), l.Suspicious(blog))
	}
	if shop.good(&l.cfg) || !blog.good(&l.cfg) {
		t.Error("good")
	}
}
