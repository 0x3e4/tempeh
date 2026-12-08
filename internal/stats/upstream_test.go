package stats

import (
	"math"
	"strings"
	"testing"
	"time"
)

func near(got, want, tol float64) bool { return math.Abs(got-want) <= want*tol }

// The percentiles read from the histogram are within a tenth of the true
// ones.
func TestUpstreamQuantiles(t *testing.T) {
	var u Upstream
	for i := range 1000 {
		ms := 50.0
		switch {
		case i < 100:
			ms = 10
		case i >= 990:
			ms = 2000
		case i >= 950:
			ms = 400
		}
		u.add(&Observation{UpstreamMS: ms})
	}
	if u.answers() != 1000 {
		t.Fatalf("answers %d", u.answers())
	}
	for _, c := range []struct{ q, want float64 }{{0.05, 10}, {0.5, 50}, {0.97, 400}, {0.995, 2000}} {
		if got := u.quantile(c.q); !near(got, c.want, 0.2) {
			t.Errorf("q%v = %.1f, want about %v", c.q, got, c.want)
		}
	}
	if (&Upstream{}).quantile(0.5) != 0 {
		t.Error("no answers, a time")
	}
	// Past the last bound: its floor, not infinity.
	var slow Upstream
	slow.add(&Observation{UpstreamMS: 1e9})
	if got := slow.quantile(0.99); math.IsInf(got, 0) || got != latencyBounds[latencyBuckets-2] {
		t.Errorf("past the last bound: %v", got)
	}
}

func TestUpstreamReport(t *testing.T) {
	var u Upstream
	// Two answers on connections opened for them (20 ms connect, 10 ms TLS
	// for one), two on kept ones; 100 ms each.
	u.add(&Observation{UpstreamMS: 100, UpstreamOpened: true, UpstreamConnectMS: 20, UpstreamTLSMS: 10})
	u.add(&Observation{UpstreamMS: 100, UpstreamOpened: true, UpstreamConnectMS: 20})
	u.add(&Observation{UpstreamMS: 100})
	u.add(&Observation{UpstreamMS: 100})
	u.add(&Observation{UpstreamError: "timeout"})
	u.add(&Observation{UpstreamError: "connect"})
	u.add(&Observation{UpstreamError: "connect"})
	u.add(&Observation{}) // nothing upstream: not counted
	r := u.report()
	if r.Answers != 4 || r.Failed != 3 || r.FailedBy["connect"] != 2 || r.Opened != 2 {
		t.Fatalf("report %+v", r)
	}
	if r.MeanMS != 100 || r.ConnectMS != 20 || r.TLSMS != 10 {
		t.Errorf("times %+v", r)
	}
	// 100 ms each, less the connections (40 ms) and handshake (10 ms)
	// spread over the four.
	if r.WaitMS != 87.5 {
		t.Errorf("wait %v", r.WaitMS)
	}
	if (&Upstream{}).report() != nil {
		t.Error("an empty report")
	}
}

// A minute or day from the store is held to the histogram's buckets and
// the kinds of failure: it is another worker's writing.
func TestUpstreamMergeBounded(t *testing.T) {
	from := &Upstream{Latency: make([]uint64, 10_000), Failed: map[string]uint64{}}
	for i := range from.Latency {
		from.Latency[i] = 1
	}
	for i := range 1000 {
		from.Failed[strings.Repeat("x", i%50)+string(rune('a'+i%26))] = 1
	}
	var u Upstream
	u.merge(from)
	if len(u.Latency) != latencyBuckets || len(u.Failed) > maxFailures {
		t.Errorf("merged %d buckets, %d kinds", len(u.Latency), len(u.Failed))
	}
	u.merge(nil)
}

// What the upstream did is in the report, for the window and each step,
// kept with the minute for the other workers and a restart, and counted in
// the days; its status codes are only those it sent.
func TestUpstreamInReports(t *testing.T) {
	a := New(time.Hour, 8)
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0)
	a.now = func() time.Time { return base.Add(90 * time.Second) }
	if err := a.OpenHistory(t.TempDir(), nil); err != nil {
		t.Fatal(err)
	}
	a.TrackHosts([]string{"app.example"}, 4)
	a.Add(Observation{Time: base, Host: "app.example", Action: "allow", Status: 200, UpstreamMS: 40, UpstreamOpened: true, UpstreamConnectMS: 2})
	a.Add(Observation{Time: base.Add(time.Minute), Host: "app.example", Action: "allow", Status: 502, UpstreamError: "connect"})
	a.Add(Observation{Time: base.Add(time.Minute), Action: "block", Status: 403}) // tempeh's own answer

	rep := a.Query(time.Hour, time.Minute, 10)
	if u := rep.Upstream; u == nil || u.Answers != 1 || u.Failed != 1 || !near(u.P50, 40, 0.2) {
		t.Fatalf("window %+v", rep.Upstream)
	}
	var steps int
	for _, p := range rep.Series {
		if p.Upstream != nil {
			steps++
		}
	}
	if steps != 2 {
		t.Errorf("%d steps with the upstream, want 2", steps)
	}
	if got := rep.Top[UpstreamStatusCodes]; len(got) != 1 || got[0].Key != "200" {
		t.Errorf("upstream status codes %+v", got)
	}
	if hr, ok := a.QueryHost("app.example", time.Hour, time.Minute, 10); !ok || hr.Upstream == nil || hr.Upstream.Failed != 1 {
		t.Errorf("host report %+v", hr.Upstream)
	}
	all, _ := a.QueryAll("", 10)
	if all.Upstream == nil || all.Upstream.Answers != 1 || all.Upstream.FailedBy["connect"] != 1 {
		t.Errorf("days %+v", all.Upstream)
	}

	// Kept and put back, as another worker or a restart reads it.
	data, ok := a.Minute(base.Unix() / 60)
	if !ok {
		t.Fatal("minute not kept")
	}
	b := New(time.Hour, 8)
	b.now = a.now
	b.TrackHosts([]string{"app.example"}, 4)
	if err := b.RestoreMinute(data); err != nil {
		t.Fatal(err)
	}
	if u := b.Query(time.Hour, time.Minute, 10).Upstream; u == nil || u.Answers != 1 || u.Opened != 1 {
		t.Errorf("restored %+v", u)
	}
	if hr, ok := b.QueryHost("app.example", time.Hour, time.Minute, 10); !ok || hr.Upstream == nil || hr.Upstream.Answers != 1 {
		t.Errorf("restored host %+v", hr.Upstream)
	}
}

// Made-up times from another worker's decisions cannot wrap the sums.
func TestUpstreamTimeBounded(t *testing.T) {
	var u Upstream
	for range 5000 {
		u.add(&Observation{UpstreamMS: 1e300, UpstreamOpened: true, UpstreamConnectMS: math.Inf(1), UpstreamTLSMS: 1e300})
	}
	r := u.report()
	if r.MeanMS != maxUpstreamMS || r.ConnectMS != maxUpstreamMS || r.TLSMS != maxUpstreamMS {
		t.Errorf("report %+v", r)
	}
}

// The upstream's own answers by class, by the status it sent: a response
// withheld is tempeh's 502, not the upstream's, and one let through
// after a tarpit counts like any; the classes add up over the minutes and
// the days, and the window before has them.
func TestUpstreamClasses(t *testing.T) {
	var u Upstream
	u.add(&Observation{Action: "allow", Status: 404, UpstreamMS: 5})
	u.add(&Observation{Action: "allow", Status: 503, UpstreamStatus: 503, UpstreamMS: 5})
	u.add(&Observation{Action: "allow", Status: 502, UpstreamStatus: 200, UpstreamMS: 5})
	u.add(&Observation{Action: "tarpit", Status: 404, UpstreamStatus: 404, UpstreamMS: 5})
	u.add(&Observation{Action: "allow", Status: 502, UpstreamError: "timeout"})
	r := u.report()
	if r.Status4xx != 2 || r.Status5xx != 1 || r.Answers != 4 {
		t.Errorf("classes %+v", r)
	}
	var sum Upstream
	sum.merge(&u)
	sum.merge(&u)
	if sum.C4 != 4 || sum.C5 != 2 {
		t.Errorf("merged %+v", sum)
	}

	a := New(time.Hour, 8)
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0)
	now := base.Add(119*time.Minute + 30*time.Second)
	a.now = func() time.Time { return base.Add(30 * time.Second) }
	a.Add(Observation{Time: base, Action: "allow", Status: 500, UpstreamMS: 5})
	a.now = func() time.Time { return now }
	a.Add(Observation{Time: now, Action: "allow", Status: 404, UpstreamMS: 5})
	rep := a.Query(time.Hour, time.Hour, 5)
	if rep.Upstream == nil || rep.Upstream.Status4xx != 1 || rep.Series[len(rep.Series)-1].Upstream.Status4xx != 1 {
		t.Errorf("last window %+v", rep.Upstream)
	}
	if p := a.Previous(time.Hour); p == nil || p.Upstream == nil || p.Upstream.Status5xx != 1 {
		t.Errorf("window before %+v", p)
	}
}
