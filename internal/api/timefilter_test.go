package api

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
)

// time= and timestamp: in q pick the decisions of a time, their dates in
// tz= (the dashboard sends the browser's), UTC without it.
func TestTimeFilter(t *testing.T) {
	now := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)
	at := func(s string) *events.Event {
		e := &events.Event{}
		e.Request.Time, _ = time.Parse(time.RFC3339, s)
		return e
	}
	for _, c := range []struct {
		q     url.Values
		in    []string
		notIn []string
	}{
		{url.Values{"time": {">=now-1h"}}, []string{"2026-12-01T15:30:00Z", "2026-12-01T15:00:00Z"}, []string{"2026-12-01T14:59:59Z"}},
		{url.Values{"time": {"2026-12-01"}, "tz": {"Europe/Vienna"}}, []string{"2026-11-30T23:30:00Z"}, []string{"2026-12-01T23:30:00Z"}},
		{url.Values{"time": {"2026-12-01"}}, []string{"2026-12-01T23:30:00Z"}, []string{"2026-11-30T23:30:00Z"}},
		{url.Values{"q": {"time:2026-12-01"}, "tz": {"Europe/Vienna"}}, []string{"2026-11-30T23:30:00Z"}, []string{"2026-12-01T23:30:00Z"}},
		{url.Values{"time": {"[2026-12-01T10:00 TO 2026-12-01T12:00]"}, "tz": {"Europe/Vienna"}},
			[]string{"2026-12-01T09:00:00Z", "2026-12-01T11:00:59Z"}, []string{"2026-12-01T08:59:59Z", "2026-12-01T11:01:00Z"}},
		// Both: the time= window and the query's.
		{url.Values{"time": {">=now-1h"}, "q": {"time:<now-30m"}}, []string{"2026-12-01T15:15:00Z"}, []string{"2026-12-01T15:45:00Z", "2026-12-01T14:45:00Z"}},
	} {
		keep, err := eventFilterAt(c.q, now)
		if err != nil {
			t.Fatalf("%v: %v", c.q, err)
		}
		for _, s := range c.in {
			if !keep(at(s)) {
				t.Errorf("%v left out %s", c.q, s)
			}
		}
		for _, s := range c.notIn {
			if keep(at(s)) {
				t.Errorf("%v took %s", c.q, s)
			}
		}
	}
	for _, c := range []struct {
		q    url.Values
		want string
	}{
		{url.Values{"tz": {"Local"}}, "tz: a time zone"},
		{url.Values{"tz": {"Mars/Base"}}, "tz: a time zone"},
		{url.Values{"tz": {strings.Repeat("A", 65)}}, "tz: a time zone"},
		{url.Values{"time": {"gestern"}}, `time: "gestern" is no time`},
		{url.Values{"time": {"now-1h"}}, "is a moment"},
		{url.Values{"time": {">=now-1h OR action:block"}}, "time: a time such as"},
		{url.Values{"time": {">=now-1h) OR (action:block"}}, "time:"},
		{url.Values{"q": {"time:2026-13-01"}}, "q: timestamp:"},
	} {
		if _, err := eventFilterAt(c.q, now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.q, err, c.want)
		}
	}
}

// A search of older decisions asks the log system for the time the
// filter takes, as the same now reads it: time= and what the query
// requires of timestamp:, never what it leaves optional.
func TestNarrowTime(t *testing.T) {
	now := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)
	match, _, from, until := narrow(url.Values{"time": {">=now-1h"}, "q": {"action:block AND time:<now-30m"}}, now)
	if match != `action:"block"` || !from.Equal(now.Add(-time.Hour)) || !until.Equal(now.Add(-30*time.Minute)) {
		t.Errorf("%q [%v, %v)", match, from, until)
	}
	_, _, from, until = narrow(url.Values{"q": {"action:block OR time:<now-30m"}, "tz": {"Europe/Vienna"}}, now)
	if !from.IsZero() || !until.IsZero() {
		t.Errorf("an optional time narrows: [%v, %v)", from, until)
	}
	_, _, from, until = narrow(url.Values{"time": {"2026-11-30"}, "tz": {"Europe/Vienna"}}, now)
	if !from.Equal(time.Date(2026, 11, 29, 23, 0, 0, 0, time.UTC)) || !until.Equal(time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC)) {
		t.Errorf("Vienna's day: [%v, %v)", from, until)
	}
}

// A link's scope names its time, from time= and the query, as the moments
// it reached when it was made, in UTC.
func TestTimeScope(t *testing.T) {
	now := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)
	for _, c := range []struct{ time, q, tz, want string }{
		{">=now-1h", "", "", "from 2026-12-01 15:00:00 UTC"},
		{"<2026-12-01", "", "Europe/Vienna", "before 2026-11-30 23:00:00 UTC"},
		{"[2026-11-30 TO 2026-11-30]", "", "Europe/Vienna", "from 2026-11-29 23:00:00 UTC to before 2026-11-30 23:00:00 UTC"},
		{"", "ip:192.0.2.1 AND time:>=now-2h", "", "from 2026-12-01 14:00:00 UTC"},
		{">=now-2h", "ip:192.0.2.1 AND time:<now-1h", "", "from 2026-12-01 14:00:00 UTC to before 2026-12-01 15:00:00 UTC"},
		{"", "ip:192.0.2.1 OR time:>=now-2h", "", ""},
		{"gestern", "", "", ""},
	} {
		q := url.Values{"time": {c.time}, "q": {c.q}, "tz": {c.tz}}
		if got := timeScope(q, now); got != c.want {
			t.Errorf("%s %s %s: %q, want %q", c.time, c.q, c.tz, got, c.want)
		}
	}
}

// TestZoneSpelling: ?tz= takes a zone only as the zone database spells
// it, so a zoneinfo directory's other spellings of one zone are not each
// a new name to keep, and past maxZones nothing more is kept.
func TestZoneSpelling(t *testing.T) {
	for _, name := range []string{"Europe/Vienna", "UTC", "Etc/GMT+5", "America/Port-au-Prince", "EST5EDT"} {
		if _, err := zone(name); err != nil {
			t.Errorf("zone(%q) = %v", name, err)
		}
	}
	for _, name := range []string{"Europe/./Vienna", "Europe//Vienna", "./Europe/Vienna", "Europe/Vienna/",
		"/etc/localtime", "../zoneinfo/UTC", "Europe/Vienna\x00", "Local", `Europe\Vienna`} {
		if _, err := zone(name); err == nil {
			t.Errorf("zone(%q) took it", name)
		}
	}
	old := zoneCount.Load()
	zoneCount.Store(maxZones)
	defer zoneCount.Store(old)
	zones.Delete("Asia/Tokyo")
	if _, err := zone("Asia/Tokyo"); err != nil {
		t.Fatal(err)
	}
	if _, kept := zones.Load("Asia/Tokyo"); kept || zoneCount.Load() != maxZones {
		t.Fatalf("kept past maxZones: %v, count %d", kept, zoneCount.Load())
	}
}
