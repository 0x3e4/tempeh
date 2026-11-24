package learn

import (
	"fmt"
	"math"
	"testing"
	"time"
)

// sim runs a learner minute by minute.
type sim struct {
	t       *testing.T
	l       *Learner
	now     time.Time
	changes []Change
}

func newSim(t *testing.T) *sim {
	s := &sim{t: t, now: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
	s.l = New(Config{})
	s.l.now = func() time.Time { return s.now }
	return s
}

// run adds n(minute) requests made by mk in each of the next minutes, and
// ticks after each.
func (s *sim) run(minutes int, n func(i int) int, mk func(i, j int) Sample) {
	for i := 0; i < minutes; i++ {
		for j := 0; j < n(i); j++ {
			x := mk(i, j)
			x.Time = s.now.Add(time.Duration(j%60) * time.Second)
			s.l.Add(x)
		}
		s.now = s.now.Add(time.Minute)
		s.changes = append(s.changes, s.l.Tick()...)
	}
}

func steady(per int) func(int) int { return func(int) int { return per } }

func visitor(i, j int) Sample {
	return Sample{Host: "shop.example.com", Route: "/cart", Status: 200, Allowed: true, Client: fmt.Sprint("ip-", j%5),
		Country: "AT", Network: "AS8447", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1", UAFamily: "chrome"}
}

// learnDays runs days of steady traffic.
func (s *sim) learnDays(days, per int) {
	s.run(days*24*60, steady(per), visitor)
}

func (s *sim) opened(metric string) *Anomaly {
	for _, c := range s.changes {
		if c.Opened && c.Anomaly.Metric == metric {
			return &c.Anomaly
		}
	}
	return nil
}

func TestNormalLearnsTheHour(t *testing.T) {
	s := newSim(t)
	s.learnDays(7, 10)
	n, ok := s.l.NormalOf("shop.example.com", "", Requests, s.now)
	if !ok || math.Abs(n.Mean-10) > 0.5 || n.Days != 7 {
		t.Fatalf("normal: %+v %v", n, ok)
	}
	if lr := s.l.Learned("shop.example.com"); !lr.Ready || lr.Days != 7 {
		t.Errorf("learning: %+v", lr)
	}
	if len(s.changes) != 0 {
		t.Errorf("anomalies in steady traffic: %+v", s.changes)
	}
}

// A flood opens an anomaly after three minutes and ends after five quiet.
func TestRiseOpensAndEnds(t *testing.T) {
	s := newSim(t)
	s.learnDays(7, 10)
	s.run(4, steady(300), visitor)
	a := s.opened(Requests)
	if a == nil || a.Kind != Rise || a.Host != "shop.example.com" || a.Normal < 9 || a.Normal > 11 {
		t.Fatalf("no rise opened: %+v", s.changes)
	}
	open, _ := s.l.Anomalies()
	if len(open) == 0 {
		t.Fatal("not listed as open")
	}
	s.run(12, steady(10), visitor)
	open, ended := s.l.Anomalies()
	if len(open) != 0 || len(ended) == 0 || ended[0].End.IsZero() || ended[0].Peak < 100 {
		t.Fatalf("not ended: open %+v ended %+v", open, ended)
	}
	if got, ok := s.l.Anomaly(a.ID); !ok || got.End.IsZero() {
		t.Errorf("by id: %+v %v", got, ok)
	}
}

// A ripple stays quiet: a short spike, and a quiet site's small one.
func TestQuietWhereItShould(t *testing.T) {
	s := newSim(t)
	s.learnDays(7, 10)
	s.run(2, steady(300), visitor) // two minutes, then normal
	s.run(10, steady(10), visitor)
	if s.opened(Requests) != nil {
		t.Error("two minutes opened an anomaly")
	}
	q := newSim(t)
	q.run(7*24*60, func(i int) int { return i % 10 / 9 }, visitor) // one request in ten minutes
	q.run(10, steady(20), visitor)                                 // twenty times the normal, under the floor
	if len(q.changes) != 0 {
		t.Errorf("a quiet site's small rise: %+v", q.changes)
	}
}

// Before a week of the hour is learned, nothing speaks.
func TestNotYetLearned(t *testing.T) {
	s := newSim(t)
	s.learnDays(3, 10)
	s.run(10, steady(1000), visitor)
	if len(s.changes) != 0 || s.l.Learned("shop.example.com").Ready {
		t.Errorf("spoke after three days: %+v", s.changes)
	}
}

// A day of flood teaches the normal only a little: tomorrow's same flood is
// an anomaly again.
func TestFloodDoesNotBecomeNormal(t *testing.T) {
	s := newSim(t)
	s.learnDays(7, 10)
	s.learnDays(1, 1000)
	n, _ := s.l.NormalOf("shop.example.com", "", Requests, s.now)
	if n.Mean > 20 {
		t.Fatalf("a day of flood moved the normal to %.1f", n.Mean)
	}
	s.run(30, steady(10), visitor) // the flood's anomaly ends
	s.changes = nil
	s.run(4, steady(1000), visitor)
	if s.opened(Requests) == nil {
		t.Error("the flood the day after was no anomaly")
	}
}

// A host whose requests fall away is an anomaly too.
func TestDrop(t *testing.T) {
	s := newSim(t)
	s.learnDays(7, 100)
	s.run(10, steady(0), visitor) // the window's mean takes five minutes to fall
	if a := s.opened(Requests); a == nil || a.Kind != Drop {
		t.Fatalf("no drop: %+v", s.changes)
	}
}

// Most requests from networks the good traffic never brought.
func TestNovelNetworks(t *testing.T) {
	s := newSim(t)
	s.learnDays(7, 10)
	s.run(5, steady(200), func(i, j int) Sample {
		x := visitor(i, j)
		x.Network, x.Allowed, x.Status = fmt.Sprint("AS", 64500+j%40), false, 403
		return x
	})
	if s.opened(NovelNetwork) == nil || s.opened(NovelCountry) != nil {
		t.Errorf("novel: %+v", s.changes)
	}
	if s.opened(Blocked) == nil {
		t.Error("200 blocked a minute was no anomaly")
	}
}

// The normal and the ended anomalies outlive a restart.
func TestSnapshotKeepsTheNormal(t *testing.T) {
	s := newSim(t)
	s.learnDays(7, 10)
	s.run(4, steady(300), visitor)
	s.run(12, steady(10), visitor)
	data, err := s.l.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	l2 := New(Config{})
	l2.now = s.l.now
	if err := l2.Restore(data); err != nil {
		t.Fatal(err)
	}
	if n, ok := l2.NormalOf("shop.example.com", "", Requests, s.now); !ok || n.Days != 7 {
		t.Errorf("normal not restored: %+v", n)
	}
	if _, ended := l2.Anomalies(); len(ended) == 0 {
		t.Error("ended anomalies not restored")
	}
}

// A flood on one route is said once, with the route: the whole host's
// anomaly of the same metric is covered by it, open and ended.
func TestRouteCoversItsHost(t *testing.T) {
	s := newSim(t)
	s.learnDays(8, 10) // the route has its series from the third hour on: a day more to be ready at hour 0
	s.run(4, steady(300), visitor)
	var whole, route int
	for _, c := range s.changes {
		if c.Opened && c.Anomaly.Metric == Requests {
			if c.Anomaly.Route == "" {
				whole++
			} else {
				route++
			}
		}
	}
	if route != 1 || whole != 0 {
		t.Fatalf("opened: %d for the route, %d for the host", route, whole)
	}
	open, _ := s.l.Anomalies()
	covered := 0
	for _, a := range open {
		if a.Covered {
			covered++
		}
	}
	if covered == 0 {
		t.Error("the host's anomaly is not marked covered")
	}
	s.changes = nil
	s.run(12, steady(10), visitor)
	for _, c := range s.changes {
		if c.Anomaly.Route == "" && c.Anomaly.Metric == Requests {
			t.Errorf("a covered anomaly's end was said: %+v", c)
		}
	}
}

// A whole host's anomaly said before its route's opened stays said: its end
// is said too. Covered is decided as it opens.
func TestCoveredOnlyAsItOpens(t *testing.T) {
	l := New(Config{})
	host := &watch{host: "shop.example.com", open: &Anomaly{ID: "h", Host: "shop.example.com", Metric: Requests, Kind: Rise, Value: 300}}
	l.watches["h"] = host
	route := &watch{host: "shop.example.com", route: "/cart", open: &Anomaly{ID: "r", Host: "shop.example.com", Route: "/cart", Metric: Requests, Kind: Rise, Value: 290}}
	l.watches["r"] = route
	l.cover([]Change{{Anomaly: *route.open, Opened: true, key: "r"}}) // the route opened later
	if host.open.Covered {
		t.Error("a host's anomaly said before was covered later")
	}
	l.cover([]Change{{Anomaly: *host.open, Opened: true, key: "h"}}) // both in one minute
	if !host.open.Covered {
		t.Error("a host's anomaly opening with its route's was not covered")
	}
}

// An anomaly's end is the minute after its last far one: four minutes of
// flood last four minutes.
func TestDuration(t *testing.T) {
	s := newSim(t)
	s.learnDays(7, 10)
	s.run(4, steady(300), visitor)
	s.run(12, steady(10), visitor)
	_, ended := s.l.Anomalies()
	if len(ended) == 0 {
		t.Fatal("not ended")
	}
	if d := ended[0].End.Sub(ended[0].Start); d != 4*time.Minute {
		t.Errorf("lasted %s", d)
	}
}

// After a restart (the snapshot and the replayed minutes), an anomaly still
// going is back as it was: not said again, and its end said with its id.
func TestRestartKeepsAnOpenAnomaly(t *testing.T) {
	s := newSim(t)
	s.learnDays(8, 10)
	start := s.now
	s.run(6, steady(300), visitor)
	open, _ := s.l.Anomalies()
	if len(open) == 0 {
		t.Fatal("nothing open")
	}
	id := ""
	for _, a := range open {
		if !a.Covered {
			id = a.ID // the one said: the route's
		}
	}
	data, err := s.l.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	r := newSim(t)
	r.now = s.now
	if err := r.l.Restore(data); err != nil {
		t.Fatal(err)
	}
	for m := -60; m < 6; m++ { // the replay: the hour before and the flood
		n := 10
		if m >= 0 {
			n = 300
		}
		at := start.Add(time.Duration(m) * time.Minute)
		for j := 0; j < n; j++ {
			x := visitor(m, j)
			x.Time = at.Add(time.Duration(j%60) * time.Second)
			r.l.Add(x)
		}
	}
	if got := r.l.Tick(); len(got) != 0 {
		t.Errorf("said again after the restart: %+v", got)
	}
	reopened := false
	ropen, _ := r.l.Anomalies()
	for _, a := range ropen {
		reopened = reopened || a.ID == id
	}
	if !reopened {
		t.Fatalf("not back as it was: %+v, want %s", ropen, id)
	}
	r.run(12, steady(10), visitor)
	ended := false
	for _, c := range r.changes {
		ended = ended || (!c.Opened && c.Anomaly.ID == id)
	}
	if !ended {
		t.Errorf("its end was not said: %+v", r.changes)
	}
}

// A route forgotten while its anomaly is open: the anomaly ends, and the
// route's normal makes room.
func TestForgottenRouteEnds(t *testing.T) {
	s := newSim(t)
	s.learnDays(8, 10)
	s.run(4, steady(300), visitor)
	if len(s.l.Routes("shop.example.com")) == 0 {
		t.Fatal("no route series")
	}
	later := s.now.Add(15 * 24 * time.Hour)
	s.l.now = func() time.Time { return later }
	s.l.Forget()
	s.l.now = func() time.Time { return s.now }
	s.now = s.now.Add(time.Minute)
	changes := s.l.Tick()
	ended := false
	for _, c := range changes {
		ended = ended || (!c.Opened && c.Anomaly.Route == "/cart")
	}
	if !ended {
		t.Errorf("the forgotten route's anomaly did not end: %+v", changes)
	}
	if _, ok := s.l.NormalOf("shop.example.com", "/cart", Requests, s.now); ok {
		t.Error("the forgotten route's normal is still kept")
	}
}

// A closed minute lets its set of clients go.
func TestSealedMinutes(t *testing.T) {
	s := newSim(t)
	s.run(10, steady(20), visitor)
	hs := s.l.hosts["shop.example.com"]
	old := s.now.Unix()/60 - 5
	if c := hs.minutes[old%Minutes].all; c.clients != nil || c.Clients == 0 {
		t.Errorf("a closed minute: %d clients, set kept %v", c.Clients, c.clients != nil)
	}
}

// Signal: an open anomaly on the host and its route, its metrics, and the
// values the host's good traffic never brought, once a week is learned.
func TestSignal(t *testing.T) {
	values := func(network string) [len(Dims)]string {
		return [len(Dims)]string{"AT", network, "t13d1516h2_8daaf6152771_e5627efa2ab1", "chrome"}
	}
	fresh := newSim(t)
	fresh.run(4*60, steady(10), visitor)
	if _, _, _, novel := fresh.l.Signal("shop.example.com", "/cart", values("AS64500")); novel != nil {
		t.Errorf("new before a week was learned: %v", novel)
	}
	s := newSim(t)
	s.learnDays(8, 10)
	if h, r, m, novel := s.l.Signal("shop.example.com", "/cart", values("AS8447")); h || r || m != nil || novel != nil {
		t.Errorf("quiet traffic: %v %v %v %v", h, r, m, novel)
	}
	s.run(4, steady(300), visitor)
	h, r, m, novel := s.l.Signal("shop.example.com", "/cart", values("AS64500"))
	if !h || !r || len(m) == 0 || m[0] != Requests || len(novel) != 1 || novel[0] != Network {
		t.Errorf("a flood: host %v route %v metrics %v new %v", h, r, m, novel)
	}
	if _, r, _, _ := s.l.Signal("shop.example.com", "/other", values("AS8447")); r {
		t.Error("another route has the anomaly")
	}
}

// A drop is no flood to rules: it opens an anomaly, but rules read none.
func TestSignalLeavesDropsOut(t *testing.T) {
	s := newSim(t)
	s.learnDays(7, 100)
	s.run(10, steady(0), visitor)
	if s.opened(Requests) == nil {
		t.Fatal("no drop opened")
	}
	if h, _, m, _ := s.l.Signal("shop.example.com", "/cart", [len(Dims)]string{}); h || m != nil {
		t.Errorf("a drop read as a flood: %v %v", h, m)
	}
}

// What tempeh answered itself (a challenge's 403) is no client error of the
// site's, and blocks are no metric rules read: a rule acting on an anomaly
// keeps none open.
func TestSignalNoFeedback(t *testing.T) {
	var c Counts
	c.add(&Sample{Status: 403, Stopped: true}, false)
	c.add(&Sample{Status: 404}, false)
	if c.Status4xx != 1 {
		t.Errorf("tempeh's own 403 counted: %d", c.Status4xx)
	}
	s := newSim(t)
	s.learnDays(8, 10)
	s.run(6, func(int) int { return 10 }, visitor)
	s.run(6, steady(200), func(i, j int) Sample {
		x := visitor(i, j)
		if j >= 10 { // all but the ordinary ten: challenged by a rule
			x.Allowed, x.Stopped, x.Status = false, true, 403
		}
		return x
	})
	_, _, m, _ := s.l.Signal("shop.example.com", "/cart", [len(Dims)]string{})
	for _, x := range m {
		if x == Blocked || x == Errors4xx {
			t.Errorf("rules read %s, which a rule makes itself", x)
		}
	}
	if h, r, _, _ := s.l.Signal("", "/cart", [len(Dims)]string{}); h || r {
		t.Error("a request without a host read the every-host signal")
	}
}
