package search

import (
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
)

var (
	testNow = time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)
	vienna  = func() *time.Location {
		l, err := time.LoadLocation("Europe/Vienna")
		if err != nil {
			panic(err)
		}
		return l
	}()
)

func utc(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return t
}

// TestTimeSpans reads each way of writing a time into the span it names:
// from inclusive, until exclusive, a zero end open. Dates without an
// offset are Vienna's (UTC+1 in winter, +2 in summer).
func TestTimeSpans(t *testing.T) {
	var open time.Time
	for _, c := range []struct {
		q           string
		from, until time.Time
	}{
		{"timestamp:2026-11-30", utc("2026-11-29T23:00:00Z"), utc("2026-11-30T23:00:00Z")},
		{"time:2026-11-30", utc("2026-11-29T23:00:00Z"), utc("2026-11-30T23:00:00Z")},
		{"TIME:2026-11-30", utc("2026-11-29T23:00:00Z"), utc("2026-11-30T23:00:00Z")},
		// The day the clocks go forward is 23 hours long, the one they go
		// back 25.
		{"time:2026-03-29", utc("2026-03-28T23:00:00Z"), utc("2026-03-29T22:00:00Z")},
		{"time:2026-10-25", utc("2026-10-24T22:00:00Z"), utc("2026-10-25T23:00:00Z")},
		// The clock shows 02:00 to 03:00 twice that night: the first, as a
		// browser reads it. The hour skipped in spring is the next one's.
		{"time:2026-10-25T02:30", utc("2026-10-25T00:30:00Z"), utc("2026-10-25T00:31:00Z")},
		{"time:2026-10-25T02", utc("2026-10-25T00:00:00Z"), utc("2026-10-25T01:00:00Z")},
		{"time:2026-10-25T03:00", utc("2026-10-25T02:00:00Z"), utc("2026-10-25T02:01:00Z")},
		{"time:2026-03-29T02:30", utc("2026-03-29T01:30:00Z"), utc("2026-03-29T01:31:00Z")},
		{"time:2026-11-30T14", utc("2026-11-30T13:00:00Z"), utc("2026-11-30T14:00:00Z")},
		{"time:2026-11-30T14:05", utc("2026-11-30T13:05:00Z"), utc("2026-11-30T13:06:00Z")},
		{`time:"2026-11-30 14:05"`, utc("2026-11-30T13:05:00Z"), utc("2026-11-30T13:06:00Z")},
		{"time:2026-11-30t14:05:07", utc("2026-11-30T13:05:07Z"), utc("2026-11-30T13:05:08Z")},
		{"time:2026-11-30T14:05:07.25Z", utc("2026-11-30T14:05:07.25Z"), utc("2026-11-30T14:05:07.26Z")},
		{"time:2026-11-30T14:05+05:30", utc("2026-11-30T08:35:00Z"), utc("2026-11-30T08:36:00Z")},
		{"time:2026-11-30T14:05-0200", utc("2026-11-30T16:05:00Z"), utc("2026-11-30T16:06:00Z")},
		// Comparisons: the span of a date is in or out as a whole.
		{"time:>=now-2h", utc("2026-12-01T14:00:00Z"), open},
		{"time:>now-15m", utc("2026-12-01T15:45:00.000000001Z"), open},
		{"time:>=NOW-1w", utc("2026-11-24T16:00:00Z"), open},
		{"time:<=now", open, utc("2026-12-01T16:00:00.000000001Z")},
		{"time:<now+1d", open, utc("2026-12-02T16:00:00Z")},
		{"time:>=2026-11-30", utc("2026-11-29T23:00:00Z"), open},
		{"time:>2026-11-30", utc("2026-11-30T23:00:00Z"), open},
		{"time:<2026-11-30", open, utc("2026-11-29T23:00:00Z")},
		{"time:<=2026-11-30", open, utc("2026-11-30T23:00:00Z")},
		{"time:<2026-11-30T14:00", open, utc("2026-11-30T13:00:00Z")},
		{"time:<=2026-11-30T14:00", open, utc("2026-11-30T13:01:00Z")},
		// Ranges: [ ] take the ends' spans, { } leave them out.
		{"time:[2026-11-28 TO 2026-11-30]", utc("2026-11-27T23:00:00Z"), utc("2026-11-30T23:00:00Z")},
		{"time:{2026-11-28 TO 2026-11-30}", utc("2026-11-28T23:00:00Z"), utc("2026-11-29T23:00:00Z")},
		{"time:[now-1d TO now-6h]", utc("2026-11-30T16:00:00Z"), utc("2026-12-01T10:00:00.000000001Z")},
		{"time:[* TO 2026-11-30]", open, utc("2026-11-30T23:00:00Z")},
		{"time:[2026-11-30T10:00 TO *]", utc("2026-11-30T09:00:00Z"), open},
	} {
		p, err := ParseIn(c.q, testNow, vienna)
		if err != nil {
			t.Errorf("%s: %v", c.q, err)
			continue
		}
		from, until := p.Window()
		if !from.Equal(c.from) || !until.Equal(c.until) {
			t.Errorf("%s: [%v, %v), want [%v, %v)", c.q, from, until, c.from, c.until)
		}
	}
	// Without a zone the dates are UTC's.
	p, _ := Parse("time:2026-11-30")
	if from, until := p.Window(); !from.Equal(utc("2026-11-30T00:00:00Z")) || !until.Equal(utc("2026-12-01T00:00:00Z")) {
		t.Errorf("UTC: [%v, %v)", from, until)
	}
}

func TestTimeErrors(t *testing.T) {
	for _, c := range []struct{ q, want string }{
		{"time:gestern", `"gestern" is no time`},
		{"time:2026-02-30", "is no time"},
		{"time:2026-11-30T25:00", "is no time"},
		{"time:2026-11-30T14:60", "is no time"},
		{"time:2026-11-30T14:00+24:00", "is no time"},
		{"time:2026-11-30Z", "is no time"},
		{"time:30.11.2026", "is no time"},
		{"time:1800000000", "is no time"},
		{"time:now-2h", "is a moment: write timestamp:>=now-2h"},
		{"time:now", "is a moment"},
		{"time:now-2M", "is no time"},
		{"time:now-2y", "is no time"},
		{"time:now-99999999w", "further than a century"},
		{"time:2026-11-*", "a time, a comparison"},
		{"time:>*", "is no time"},
		{"time:[2026-11-30 TO tomorrow]", `"tomorrow" is no time`},
		{"time:[2026-11-30 TO]", `"" is no time`},
	} {
		_, err := ParseIn(c.q, testNow, vienna)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.q, err, c.want)
		}
	}
}

func TestTimeMatch(t *testing.T) {
	at := func(s string) *events.Event {
		e := &events.Event{}
		if s != "" {
			e.Request.Time = utc(s)
		}
		return e
	}
	for _, c := range []struct {
		q    string
		e    *events.Event
		want bool
	}{
		{"time:2026-11-30", at("2026-11-29T23:00:00Z"), true},
		{"time:2026-11-30", at("2026-11-30T22:59:59.999999999Z"), true},
		{"time:2026-11-30", at("2026-11-30T23:00:00Z"), false},
		{"time:2026-11-30", at("2026-11-29T22:59:59Z"), false},
		{"time:>=now-1h", at("2026-12-01T15:30:00Z"), true},
		{"time:>=now-1h", at("2026-12-01T14:59:59Z"), false},
		{"time:<=2026-11-30T14:00", at("2026-11-30T13:00:59Z"), true},
		{"time:<=2026-11-30T14:00", at("2026-11-30T13:01:00Z"), false},
		{"NOT time:2026-11-30", at("2026-11-30T12:00:00Z"), false},
		{"NOT time:2026-11-30", at("2026-12-01T12:00:00Z"), true},
		{"time:(2026-11-28 OR 2026-11-30)", at("2026-11-30T12:00:00Z"), true},
		{"time:(2026-11-28 OR 2026-11-30)", at("2026-11-29T12:00:00Z"), false},
		{"_exists_:timestamp", at("2026-11-30T12:00:00Z"), true},
		// A decision without a time is in no window.
		{"_exists_:timestamp", at(""), false},
		{"time:<now", at(""), false},
	} {
		p, err := ParseIn(c.q, testNow, vienna)
		if err != nil {
			t.Fatalf("%s: %v", c.q, err)
		}
		if got := p.Match(c.e); got != c.want {
			t.Errorf("%s on %v: %v", c.q, c.e.Request.Time, got)
		}
	}
}

// TestTimeWindow: only required times narrow a log system's search; what
// OR or NOT does with a time is left to the filter.
func TestTimeWindow(t *testing.T) {
	var open time.Time
	for _, c := range []struct {
		q           string
		from, until time.Time
	}{
		{"", open, open},
		{"action:block", open, open},
		{"action:block AND time:>=now-1h", utc("2026-12-01T15:00:00Z"), open},
		{"+action:block +time:>=now-1h", utc("2026-12-01T15:00:00Z"), open},
		{"time:>=now-1d AND time:<now-1h AND time:>=now-2d", utc("2026-11-30T16:00:00Z"), utc("2026-12-01T15:00:00Z")},
		{"action:block AND (country:CN AND time:<now-1h)", open, utc("2026-12-01T15:00:00Z")},
		{"action:block OR time:>=now-1h", open, open},
		{"action:block time:>=now-1h", open, open},
		{"action:block AND NOT time:>=now-1h", open, open},
		{"time:(2026-11-28 OR 2026-11-30)", open, open},
		{"(time:>=now-1h)", utc("2026-12-01T15:00:00Z"), open},
		// Windows that do not meet: until is not after from.
		{"time:>=now-1h AND time:<now-2h", utc("2026-12-01T15:00:00Z"), utc("2026-12-01T14:00:00Z")},
	} {
		p, err := ParseIn(c.q, testNow, vienna)
		if err != nil {
			t.Fatalf("%s: %v", c.q, err)
		}
		from, until := p.Window()
		if !from.Equal(c.from) || !until.Equal(c.until) {
			t.Errorf("%s: [%v, %v), want [%v, %v)", c.q, from, until, c.from, c.until)
		}
	}
}

// TestTimeElsewhere: a time is no condition a log system checks in the
// query (the search's window carries it), never renders into Graylog's
// query, picks no decisions for a shared link and is no word to rewrite.
func TestTimeElsewhere(t *testing.T) {
	for _, c := range []struct{ q, graylog string }{
		{"time:>=now-1h", ""},
		{"action:block AND time:>=now-1h", `action:"block"`},
		{"NOT time:2026-11-30", ""},
		{"action:block AND NOT time:2026-11-30", `action:"block"`},
	} {
		p, err := ParseIn(c.q, testNow, vienna)
		if err != nil {
			t.Fatalf("%s: %v", c.q, err)
		}
		if g := p.Graylog(); g != c.graylog {
			t.Errorf("%s: Graylog %q, want %q", c.q, g, c.graylog)
		}
		if m := p.Musts(); len(m) > 1 || len(m) == 1 && m[0].Field != "action" {
			t.Errorf("%s: Musts %+v", c.q, m)
		}
		if len(p.Terms()) > 1 || p.Rewrite(func(Term) (string, bool) { return "x", true }) != strings.Replace(c.q, "block", "x", 1) {
			t.Errorf("%s: a time was rewritten", c.q)
		}
	}
	for q, want := range map[string]bool{
		"time:>=now-1h":                  false,
		"time:2026-11-30":                false,
		"time:>=now-1h AND ip:192.0.2.1": true,
		"time:>=now-1h OR ip:192.0.2.1":  false,
		"_exists_:timestamp":             false,
	} {
		p, _ := ParseIn(q, testNow, vienna)
		if p.Picks() != want {
			t.Errorf("%s: Picks %v", q, !want)
		}
	}
}

func TestParseTime(t *testing.T) {
	for _, v := range []string{">=now-1h", "2026-11-30", "[2026-11-28 TO 2026-11-30]", "{now-1d TO now}", `"2026-11-30 14:00"`, "<2026-11-30T14:00Z"} {
		p, err := ParseTime(v, testNow, vienna)
		if err != nil {
			t.Errorf("%s: %v", v, err)
			continue
		}
		if from, until := p.Window(); from.IsZero() && until.IsZero() {
			t.Errorf("%s: no window", v)
		}
	}
	for _, v := range []string{"", " ", "now-1h", "gestern", ">=now-1h OR action:block", ">=now-1h action:block",
		"(2026-11-28 OR 2026-11-30)", "(-2026-11-30)", "(2026-11-30)", "2026-11-30) OR (action:block", ">=now-1h AND ip:192.0.2.1", strings.Repeat("9", 201)} {
		if _, err := ParseTime(v, testNow, vienna); err == nil {
			t.Errorf("%q taken", v)
		}
	}
}
