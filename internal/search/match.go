package search

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// Match reports whether the decision matches the query.
func (q *Query) Match(e *events.Event) bool {
	if q.Empty() {
		return true
	}
	return q.root.match(e)
}

func matchNode(n node, e *events.Event) bool {
	if g, ok := n.(*group); ok {
		return g.match(e)
	}
	return n.(*term).match(e)
}

func (g *group) match(e *events.Event) bool {
	required, optional := false, false
	for _, c := range g.clauses {
		switch c.occur {
		case mustNot:
			if matchNode(c.node, e) {
				return false
			}
		case must:
			required = true
			if !matchNode(c.node, e) {
				return false
			}
		}
	}
	if required {
		return true
	}
	for _, c := range g.clauses {
		if c.occur == should {
			optional = true
			if matchNode(c.node, e) {
				return true
			}
		}
	}
	return !optional
}

func (t *term) match(e *events.Event) bool {
	f := t.field
	if f == nil {
		return t.anywhere(e)
	}
	if f.kind == timeField {
		at := e.Request.Time
		return !at.IsZero() && (t.kind == exists || inSpan(at, t.from, t.until))
	}
	if f.kind == numberField {
		v, ok := f.num(e)
		switch {
		case !ok:
			return false
		case t.kind == exists:
			return true
		}
		return (v > t.lo || t.incLo && v == t.lo) && (v < t.hi || t.incHi && v == t.hi)
	}
	for _, v := range f.text(e) {
		if v == "" {
			continue
		}
		if t.kind == exists {
			return true
		}
		if t.value(f, v) {
			return true
		}
	}
	return false
}

// value matches one of a field's values: all of it, ignoring case.
func (t *term) value(f *Field, v string) bool {
	if t.glob {
		return globMatch(t.pat, strings.ToLower(v))
	}
	if f.kind == addrField && t.addr.IsValid() {
		a, err := netip.ParseAddr(v)
		return err == nil && t.addr.Contains(a.Unmap())
	}
	return strings.EqualFold(v, t.low)
}

// anywhere matches a word without a field: a part of what a person would
// search a decision for, its request id, client and its network, JA4, host,
// path and query, user agent, bot or agent and its operator, swarm id,
// route, MCP endpoint, tools and methods, reason, and the ids and titles of
// matched rules.
func (t *term) anywhere(e *events.Event) bool {
	if !t.glob && t.low == "" {
		return true
	}
	r := &e.Request
	for _, s := range []string{r.ID, r.ClientIP, edge.NetworkName(&r.Client), r.TLS.JA4, r.Host, r.Path, r.Query, r.Headers["user-agent"], e.Decision.Reason, r.Client.Country,
		r.Client.Bot, r.Client.Operator, r.Client.SignatureAgent, r.Swarm.ID, r.Route, r.MCP.Endpoint, strings.Join(r.MCP.Tools, " "),
		strings.Join(r.MCP.Methods, " ")} {
		if t.part(s) {
			return true
		}
	}
	for _, ms := range [][]engine.Match{e.Decision.Matches, e.ResponseMatches} {
		for _, m := range ms {
			if t.part(m.Rule) || t.part(m.Title) {
				return true
			}
		}
	}
	return false
}

func (t *term) part(s string) bool {
	if s == "" {
		return false
	}
	s = strings.ToLower(s)
	if t.glob {
		return globMatch(t.unanchored(), s)
	}
	return strings.Contains(s, t.low)
}

// unanchored is the pattern found anywhere in a value: wp-* finds
// /wp-login.php.
func (t *term) unanchored() []patPart {
	return append(append([]patPart{{star: true}}, t.pat...), patPart{star: true})
}

// A pattern, as a field's value takes it: * matches any run of
// characters, ? one; \ makes either one literal.
type patPart struct {
	star, one bool
	r         rune
}

func compile(pattern string) []patPart {
	var out []patPart
	escaped := false
	for _, r := range pattern {
		switch {
		case escaped:
			out = append(out, patPart{r: r})
			escaped = false
		case r == '\\':
			escaped = true
		case r == '*':
			if len(out) == 0 || !out[len(out)-1].star {
				out = append(out, patPart{star: true})
			}
		case r == '?':
			out = append(out, patPart{one: true})
		default:
			out = append(out, patPart{r: r})
		}
	}
	return out
}

// globMatch matches all of s, in time bounded by len(p)*len(s): a star
// that fails is retried one character later, never more than once per
// position.
func globMatch(p []patPart, s string) bool {
	rs := []rune(s)
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(rs) {
		switch {
		case pi < len(p) && !p[pi].star && (p[pi].one || p[pi].r == rs[si]):
			pi++
			si++
		case pi < len(p) && p[pi].star:
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi].star {
		pi++
	}
	return pi == len(p)
}

func formatNumber(v float64) string {
	if v == 0 {
		v = 0 // -0 as 0, as a log system holds it
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}
