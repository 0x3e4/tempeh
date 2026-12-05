package stats

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func answered(at time.Time, method, route string, status int, ms float64) Observation {
	return Observation{Time: at, Action: "allow", Host: "app.example", Path: route, Method: method, Route: route, Status: status, UpstreamMS: ms}
}

// An endpoint is what the upstream or the cache answered, by method, host
// and route, with its classes, its times and a series; tempeh's own
// answers are not in it.
func TestEndpoints(t *testing.T) {
	a := New(time.Hour, 8)
	base := time.Unix(1_700_000_000-1_700_000_000%600, 0)
	now := base.Add(19 * time.Minute)
	a.now = func() time.Time { return now }
	for i := range 20 {
		at := base.Add(time.Duration(i) * time.Minute)
		a.Add(answered(at, "GET", "/api/items/:id", 200, 10))
		a.Add(answered(at, "GET", "/api/items/:id", 200, 10))
	}
	a.Add(answered(base, "GET", "/api/items/:id", 404, 10))
	a.Add(answered(base, "GET", "/api/items/:id", 503, 900))
	failed := answered(base, "GET", "/api/items/:id", 502, 0)
	failed.UpstreamError = "timeout"
	a.Add(failed)
	cached := answered(base.Add(15*time.Minute), "POST", "/login", 200, 0)
	cached.Cached = true
	a.Add(cached)
	a.Add(answered(base, "BREW", "/pot", 418, 5))
	// Not the upstream's: blocked by tempeh, answered by nobody, no host.
	a.Add(Observation{Time: base, Action: "block", Host: "app.example", Path: "/wp-login.php", Method: "GET", Route: "/wp-login.php", Status: 403})
	noHost := answered(base, "GET", "/x", 200, 5)
	noHost.Host = ""
	a.Add(noHost)
	// A guess the upstream answered 404 or 405 takes no place; a rule on
	// the answer blocked one: tempeh's 403.
	a.Add(answered(base, "GET", "/.env", 404, 5))
	a.Add(answered(base, "PUT", "/api/items/:id", 405, 5))
	onAnswer := answered(base, "GET", "/admin", 403, 5)
	onAnswer.Action = "block"
	a.Add(onAnswer)

	rep := a.Query(20*time.Minute, 10*time.Minute, 10)
	if len(rep.Endpoints) != 3 {
		t.Fatalf("endpoints %+v", rep.Endpoints)
	}
	e := rep.Endpoints[0]
	if e.Method != "GET" || e.Host != "app.example" || e.Route != "/api/items/:id" || e.Requests != 43 || e.Counted != 43 {
		t.Errorf("first %+v", e)
	}
	if e.Status4xx != 1 || e.Status5xx != 1 || e.Failed != 1 || e.Answers != 42 {
		t.Errorf("classes %+v", e)
	}
	if e.P50 < 9 || e.P50 > 11 || e.P95 < 9 || e.P95 > 11 {
		t.Errorf("times p50 %v p95 %v", e.P50, e.P95)
	}
	if len(e.Series) != len(rep.Series) || len(e.Series) != 2 || e.Series[0] != 23 || e.Series[1] != 20 {
		t.Errorf("series %v of %d steps", e.Series, len(rep.Series))
	}
	var post, other *EndpointReport
	for i := range rep.Endpoints {
		switch rep.Endpoints[i].Method {
		case "POST":
			post = &rep.Endpoints[i]
		case "OTHER":
			other = &rep.Endpoints[i]
		}
	}
	if post == nil || post.Cached != 1 || post.Answers != 0 || post.P95 != 0 || post.Series[1] != 1 {
		t.Errorf("cached %+v", post)
	}
	if other == nil || other.Route != "/pot" || other.Status4xx != 1 {
		t.Errorf("a method not known %+v", other)
	}
	// As many as asked for.
	if got := a.Query(20*time.Minute, time.Minute, 1).Endpoints; len(got) != 1 || got[0].Route != "/api/items/:id" {
		t.Errorf("one row %+v", got)
	}
	// None: an array all the same.
	if b, _ := json.Marshal(New(time.Hour, 8).Query(time.Hour, time.Minute, 5)); !json.Valid(b) || !strings.Contains(string(b), `"endpoints":[]`) {
		t.Errorf("empty %s", b)
	}
}

// A full table replaces the endpoint counted least; the newcomer's count
// carries what it took over, its shares only what it counted.
func TestEndpointsReplace(t *testing.T) {
	tab := endpoints{k: 2}
	o := answered(time.Now(), "GET", "/a", 200, 5)
	for range 3 {
		tab.add("GET app.example/a", &o)
	}
	tab.add("GET app.example/b", &o)
	bad := answered(time.Now(), "GET", "/c", 500, 5)
	tab.add("GET app.example/c", &bad)
	if len(tab.m) != 2 || tab.m["GET app.example/b"] != nil {
		t.Fatalf("table %v", tab.m)
	}
	c := tab.m["GET app.example/c"]
	if c.N != 2 || c.Over != 1 || c.C5 != 1 {
		t.Errorf("newcomer %+v", c)
	}
	if r := endpointReport("GET app.example/c", c, 1); r.Requests != 2 || r.Counted != 1 {
		t.Errorf("report %+v", r)
	}
	// The histogram widens both ways.
	var e endpoint
	e.addLat(10, 1)
	e.addLat(4, 2)
	e.addLat(12, 1)
	if e.Lo != 4 || len(e.Lat) != 9 || e.Lat[0] != 2 || e.Lat[6] != 1 || e.Lat[8] != 1 {
		t.Errorf("histogram lo %d %v", e.Lo, e.Lat)
	}
}

// A minute from the store keeps its endpoints, as many as this worker
// tracks, each held to the histogram's buckets.
func TestEndpointsKept(t *testing.T) {
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0)
	src := New(time.Hour, 8)
	src.now = func() time.Time { return base.Add(30 * time.Second) }
	src.Add(answered(base, "GET", "/a", 200, 20))
	data, ok := src.Minute(base.Unix() / 60)
	if !ok {
		t.Fatal("not kept")
	}
	a := New(time.Hour, 8)
	a.now = src.now
	if err := a.RestoreMinute(data); err != nil {
		t.Fatal(err)
	}
	if got := a.Query(time.Hour, time.Minute, 5).Endpoints; len(got) != 1 || got[0].Answers != 1 || got[0].P95 == 0 {
		t.Errorf("restored %+v", got)
	}

	m := minuteJSON{Minute: 1, Endpoints: map[string]*endpoint{}}
	for i := range 100 {
		m.Endpoints["GET h/"+strconv.Itoa(i)] = &endpoint{N: 1, Over: 5, Lo: 1 << 30, Lat: make([]uint64, 3)}
	}
	m.Endpoints["GET h/long"] = &endpoint{N: 1, Lo: 60, Lat: make([]uint64, 20)}
	m.Endpoints["GET h/nil"] = nil
	b := m.bucket(8)
	if len(b.ends.m) > 8 || b.ends.k != 8 {
		t.Fatalf("kept %d of k %d", len(b.ends.m), b.ends.k)
	}
	for k, e := range b.ends.m {
		if e == nil || e.Over > e.N || e.Lo+len(e.Lat) > latencyBuckets {
			t.Errorf("%s: %+v", k, e)
		}
	}
	// Summed up into a report, nothing reaches past the buckets.
	counts := map[string]uint64{}
	countEndpoints(counts, b.ends.m)
	rows := endpointRows(counts, 0, 1, func(add func(int, map[string]*endpoint)) { add(0, b.ends.m); add(5, b.ends.m) })
	if len(rows) != len(b.ends.m) || rows[0].Series[0] != 1 {
		t.Errorf("rows %+v", rows)
	}
}

// The days keep their endpoints for every host: a host's report of the
// days takes its own, a closed day keeps the busiest, and a day from the
// store is held as a minute is.
func TestEndpointsDays(t *testing.T) {
	now := noon(0)
	a := worker(t, "", nil, &now)
	a.Add(answered(now, "GET", "/a", 200, 10))
	a.Add(answered(now, "GET", "/a", 200, 10))
	other := answered(now, "GET", "/b", 200, 10)
	other.Host = "other.example"
	a.Add(other)
	now = noon(1)
	a.Add(answered(now, "GET", "/a", 500, 10))

	rep, _ := a.QueryAll("", 5)
	if len(rep.Endpoints) != 2 || rep.Endpoints[0].Requests != 3 || rep.Endpoints[0].Status5xx != 1 {
		t.Fatalf("days %+v", rep.Endpoints)
	}
	if s := rep.Endpoints[0].Series; len(s) != 2 || s[0] != 2 || s[1] != 1 {
		t.Errorf("series %v", s)
	}
	one, _ := a.QueryAll("other.example", 5)
	if len(one.Endpoints) != 1 || one.Endpoints[0].Route != "/b" {
		t.Errorf("host %+v", one.Endpoints)
	}

	d := &Day{Date: dayName(dayNumber(noon(5))), Endpoints: map[string]*endpoint{}}
	d.Requests = 1
	for i := range 100 {
		d.Endpoints["GET h/"+strconv.Itoa(i)] = &endpoint{N: uint64(i), Lo: -3, Lat: []uint64{1}}
	}
	a.mu.Lock()
	a.adopt(dayNumber(noon(5)), d)
	a.mu.Unlock()
	if len(d.Endpoints) > 8*dayTopFactor {
		t.Errorf("adopted %d", len(d.Endpoints))
	}
	for _, e := range d.Endpoints {
		if e.Lo != 0 || e.Lat != nil {
			t.Errorf("held %+v", e)
		}
	}
	d.trim(8)
	if len(d.Endpoints) != 8 {
		t.Errorf("trimmed %d", len(d.Endpoints))
	}
}
