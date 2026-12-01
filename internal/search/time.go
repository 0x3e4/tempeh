package search

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A time in a query is a moment (now, now-2h) or a date and time of some
// precision: a day, an hour, a minute, a second or finer. A date stands for
// all of its precision, as Elasticsearch and Graylog read one: 2026-11-30
// is that whole day, <=2026-11-30 takes the day, <2026-11-30 ends before
// it. A date without an offset is in the query's zone (ParseIn).
//
// Every time term holds a span, from inclusive to until exclusive, a zero
// end open: what a range, a comparison or a single date names comes down
// to that.

// span is a time's start and its end: start plus its precision.
type span struct{ start, end time.Time }

var (
	dateForm = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})(?:[Tt ](\d{2})(?::(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?)?([Zz]|[+-]\d{2}:?\d{2})?)?$`)
	relForm  = regexp.MustCompile(`^(?i:now)(?:([+-])(\d{1,9})([smhdw]))?$`)
	units    = map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}
)

// maxShift bounds now-<n><unit>: no decision is older than a century, and
// none is from the future.
const maxShift = 100 * 365 * 24 * time.Hour

func timeError(f *Field, s string) error {
	return fmt.Errorf("%s: %q is no time: a date such as 2026-11-30 or 2026-11-30T14:00, or now-2h", f.Name, s)
}

// span reads a time: relative says it is now or a time from it, a moment.
func (p *parser) span(f *Field, s string) (sp span, relative bool, err error) {
	if m := relForm.FindStringSubmatch(s); m != nil {
		t := p.q.now
		if m[1] != "" {
			n, _ := strconv.ParseInt(m[2], 10, 64)
			u := units[m[3]]
			if n > int64(maxShift/u) {
				return span{}, true, fmt.Errorf("%s: %s reaches further than a century", f.Name, s)
			}
			d := time.Duration(n) * u
			if m[1] == "-" {
				d = -d
			}
			t = t.Add(d)
		}
		return span{t, t.Add(time.Nanosecond)}, true, nil
	}
	m := dateForm.FindStringSubmatch(s)
	if m == nil {
		return span{}, false, timeError(f, s)
	}
	num := func(i int) int { n, _ := strconv.Atoi(m[i]); return n }
	y, mo, d := num(1), num(2), num(3)
	h, mi, sec, ns := num(4), num(5), num(6), 0
	if m[7] != "" {
		ns = num(7)
		for range 9 - len(m[7]) {
			ns *= 10
		}
	}
	// The numbers must be a date and a time as written: 2026-02-30 and
	// 25:00 are none (a UTC clock has no gaps to move them).
	if u := time.Date(y, time.Month(mo), d, h, mi, sec, 0, time.UTC); u.Year() != y || int(u.Month()) != mo ||
		u.Day() != d || u.Hour() != h || u.Minute() != mi || u.Second() != sec {
		return span{}, false, timeError(f, s)
	}
	loc := p.q.loc
	switch z := m[8]; {
	case z == "Z" || z == "z":
		loc = time.UTC
	case z != "":
		zh, _ := strconv.Atoi(z[1:3])
		zm, _ := strconv.Atoi(strings.TrimPrefix(z[3:], ":"))
		if zh > 23 || zm > 59 {
			return span{}, false, timeError(f, s)
		}
		off := zh*3600 + zm*60
		if z[0] == '-' {
			off = -off
		}
		loc = time.FixedZone("", off)
	}
	start := firstAt(y, mo, d, h, mi, sec, ns, loc)
	var end time.Time
	switch {
	case m[4] == "":
		end = firstAt(y, mo, d+1, 0, 0, 0, 0, loc) // a day, 23 or 25 hours long where the clock changes
	case m[5] == "":
		end = start.Add(time.Hour)
	case m[6] == "":
		end = start.Add(time.Minute)
	case m[7] == "":
		end = start.Add(time.Second)
	default:
		step := time.Duration(1)
		for range 9 - len(m[7]) {
			step *= 10
		}
		end = start.Add(step)
	}
	return span{start, end}, false, nil
}

// firstAt is a date and time on loc's clock: where the clock shows it
// twice (the hour it goes back), the first time, as browsers read it, so
// a time picked on the dashboard is the one searched.
func firstAt(y, mo, d, h, mi, sec, ns int, loc *time.Location) time.Time {
	t := time.Date(y, time.Month(mo), d, h, mi, sec, ns, loc)
	for _, back := range []time.Duration{time.Hour, 30 * time.Minute} {
		if e := t.Add(-back).In(loc); e.Year() == t.Year() && e.YearDay() == t.YearDay() && e.Hour() == t.Hour() &&
			e.Minute() == t.Minute() && e.Second() == t.Second() {
			return e
		}
	}
	return t
}

// timeWord makes a single time a term: all of its span. A moment alone
// names a nanosecond, nothing anyone means: it asks for a comparison.
func (p *parser) timeWord(t *term) error {
	if t.glob {
		return fmt.Errorf("%s: a time, a comparison such as >=now-2h, or a range such as [2026-11-30 TO 2026-12-01]", t.field.Name)
	}
	sp, relative, err := p.span(t.field, t.text)
	if err != nil {
		return err
	}
	if relative {
		return fmt.Errorf("%s:%s is a moment: write %s:>=%s, or a range such as [%s TO now]", t.field.Name, t.text, t.field.Name, t.text, t.text)
	}
	t.kind, t.from, t.until = rng, sp.start, sp.end
	return nil
}

// timeBound reads one end of a range or a comparison: side < 0 the lower,
// > 0 the upper; with incl the time's span is in, else it is out. * is
// open where a range takes it.
func (p *parser) timeBound(f *Field, s string, side int, incl, star bool) (time.Time, error) {
	if s == "*" && star {
		return time.Time{}, nil
	}
	sp, _, err := p.span(f, s)
	if err != nil {
		return time.Time{}, err
	}
	switch {
	case side < 0 && incl, side > 0 && !incl:
		return sp.start, nil
	default:
		return sp.end, nil
	}
}

// inSpan reports whether t is in [from, until), a zero end open.
func inSpan(t, from, until time.Time) bool {
	return (from.IsZero() || !t.Before(from)) && (until.IsZero() || t.Before(until))
}

// Window is the time every decision the query matches is in, as its
// required clauses on timestamp say: from inclusive, until exclusive, a
// zero end open. A log system searched for older decisions need look no
// further. Times under OR or NOT narrow nothing here: the filter decides.
// An empty window (until not after from) matches nothing.
func (q *Query) Window() (from, until time.Time) {
	if q.Empty() {
		return
	}
	window(q.root, &from, &until)
	return
}

func window(g *group, from, until *time.Time) {
	var required []node
	shoulds := 0
	for _, c := range g.clauses {
		switch c.occur {
		case must:
			required = append(required, c.node)
		case should:
			shoulds++
		}
	}
	if len(required) == 0 && shoulds == 1 {
		for _, c := range g.clauses {
			if c.occur == should {
				required = append(required, c.node)
			}
		}
	}
	for _, n := range required {
		switch n := n.(type) {
		case *term:
			if n.field != nil && n.field.kind == timeField && n.kind == rng {
				*from, *until = Intersect(*from, *until, n.from, n.until)
			}
		case *group:
			window(n, from, until)
		}
	}
}

// Intersect is the time in both windows, a zero end open.
func Intersect(from, until, from2, until2 time.Time) (time.Time, time.Time) {
	if !from2.IsZero() && (from.IsZero() || from2.After(from)) {
		from = from2
	}
	if !until2.IsZero() && (until.IsZero() || until2.Before(until)) {
		until = until2
	}
	return from, until
}

// ParseTime reads a time filter alone, as the API's time= takes it: one
// time, a comparison (>=now-1h) or a range ([2026-11-30 TO 2026-12-01]),
// as timestamp: takes it in a query, and nothing else.
func ParseTime(v string, now time.Time, loc *time.Location) (*Query, error) {
	bad := fmt.Errorf("a time such as 2026-11-30, a comparison such as >=now-1h, or a range such as [2026-11-30 TO 2026-12-01]")
	if strings.TrimSpace(v) == "" || len(v) > 200 {
		return nil, bad
	}
	q, err := ParseIn(timestamp.Name+":"+v, now, loc)
	if err != nil {
		return nil, err
	}
	// One time, as it stands: no group around it, no NOT before it.
	if q.Empty() || len(q.root.clauses) != 1 || len(q.terms) != 1 || q.terms[0].field != timestamp ||
		q.root.clauses[0].node != node(q.terms[0]) || q.root.clauses[0].occur == mustNot {
		return nil, bad
	}
	return q, nil
}
