package search

import (
	"math"
	"strings"
)

// Graylog returns the part of the query Graylog can match itself, in its
// query syntax, or "" for none. It finds every decision the query matches
// and maybe more (the whole query runs on what Graylog returns), so a
// search of older decisions does not page through every decision to find
// a few: only fields Graylog holds as matched here go into it (action,
// client_ip, status, score, country, asn, shadow_action, bot_verified,
// greynoise, greynoise_noise, greynoise_riot),
// as plain values and ranges; words, patterns and the other fields are
// left to the filter.
func (q *Query) Graylog() string {
	if q.Empty() {
		return ""
	}
	s, _ := q.root.graylog()
	return s
}

// graylog renders a node: exact reports that Graylog finds what the node
// matches and nothing else, so it can stand under NOT. A node that cannot
// be rendered at all is "": anything.
func (g *group) graylog() (string, bool) {
	var musts, nots, shoulds []string
	exact, required, optionalExact := true, false, true
	optional := 0 // should clauses, said or not
	for _, c := range g.clauses {
		s, ok := render(c.node)
		switch c.occur {
		case must:
			required = true
			if s != "" {
				musts = append(musts, s)
			}
			exact = exact && ok
		case mustNot:
			// Leaving out what Graylog cannot say leaves more in:
			// only an exact clause can be negated there.
			if ok {
				nots = append(nots, "NOT "+s)
			} else {
				exact = false
			}
		case should:
			optional++
			if s == "" || !ok {
				optionalExact = false
			}
			if s != "" {
				shoulds = append(shoulds, s)
			}
		}
	}
	var parts []string
	parts = append(parts, musts...)
	if !required && optional > 0 {
		// One should clause Graylog cannot say could match anything: the
		// others then narrow nothing.
		switch {
		case optionalExact && len(shoulds) == 1:
			parts = append(parts, shoulds[0])
		case optionalExact:
			parts = append(parts, "("+strings.Join(shoulds, " OR ")+")")
		default:
			exact = false
		}
	}
	parts = append(parts, nots...)
	if len(parts) == 0 {
		return "", false
	}
	if len(parts) == 1 && len(nots) == 0 {
		return parts[0], exact
	}
	return "(" + strings.Join(parts, " AND ") + ")", exact
}

func render(n node) (string, bool) {
	if g, ok := n.(*group); ok {
		return g.graylog()
	}
	t := n.(*term)
	f := t.field
	if f == nil || !f.held || t.glob || t.kind == exists {
		return "", false
	}
	if t.kind == rng {
		if t.lo == t.hi && t.incLo && t.incHi {
			return f.Name + ":" + formatNumber(t.lo), true
		}
		open, close := "{", "}"
		if t.incLo {
			open = "["
		}
		if t.incHi {
			close = "]"
		}
		return f.Name + ":" + open + bound(t.lo) + " TO " + bound(t.hi) + close, true
	}
	v := t.text
	switch {
	case f.kind == addrField:
		if !t.addr.IsValid() {
			// A pseudonym, which the events hold in lowercase.
			v = strings.ToLower(v)
		} else if !t.addr.IsSingleIP() {
			return "", false // a network: Graylog holds the address as text
		} else {
			v = t.addr.Addr().String()
		}
	case f.kind == boolField:
		v = t.low
	case f.canon != nil:
		v = f.canon(v)
	}
	return f.Name + ":" + quote(v), true
}

func bound(v float64) string {
	if math.IsInf(v, 0) {
		return "*"
	}
	return formatNumber(v)
}

// quote makes a value one phrase of Graylog's query syntax.
func quote(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}
