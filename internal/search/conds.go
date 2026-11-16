package search

import (
	"math"
	"slices"
	"strings"
)

// Cond is one condition a log system can check itself: Field equal to one
// of Values, or, for a number, within [Lo, Hi] (IncLo and IncHi say
// whether the ends are in; ±Inf for an open end). Values are written as
// tempeh writes the field (lowercase actions, uppercase countries, an
// address as Go prints it).
type Cond struct {
	Field        string
	Values       []string
	Number       bool // a number field: status, score, asn
	Range        bool
	Lo, Hi       float64
	IncLo, IncHi bool
}

// Musts are the conditions every decision the query matches meets, on the
// fields log systems hold as tempeh matches them (those Graylog takes too,
// see Graylog): a decision a log system finds by all of them may still not
// match, which the filter decides on what comes back, but one it leaves
// out never does. A field group of values (country:(CN OR RU)) is one
// condition; what is negated, optional or a pattern is left to the filter.
func (q *Query) Musts() []Cond {
	if q.Empty() {
		return nil
	}
	return musts(q.root)
}

func musts(g *group) []Cond {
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
	// Without must clauses, a single should clause is required: there is
	// nothing else to match.
	if len(required) == 0 && shoulds == 1 {
		for _, c := range g.clauses {
			if c.occur == should {
				required = append(required, c.node)
			}
		}
	}
	var out []Cond
	for _, n := range required {
		switch n := n.(type) {
		case *term:
			if c, ok := condOf(n); ok {
				out = append(out, c)
			}
		case *group:
			if c, ok := oneOf(n); ok {
				out = append(out, c)
				continue
			}
			out = append(out, musts(n)...)
		}
	}
	return out
}

// oneOf reads a group of should clauses only, each a value of the same
// field, as one condition: the field is one of them.
func oneOf(g *group) (Cond, bool) {
	var c Cond
	for _, cl := range g.clauses {
		t, ok := cl.node.(*term)
		if cl.occur != should || !ok {
			return Cond{}, false
		}
		one, ok := condOf(t)
		if !ok || one.Range || c.Field != "" && one.Field != c.Field {
			return Cond{}, false
		}
		c.Field, c.Number = one.Field, one.Number
		c.Values = append(c.Values, one.Values...)
	}
	slices.Sort(c.Values)
	c.Values = slices.Compact(c.Values)
	return c, c.Field != ""
}

// condOf is a term as a condition, when the field is one log systems hold
// as tempeh matches it and the value is a value, not a pattern.
func condOf(t *term) (Cond, bool) {
	f := t.field
	if f == nil || !f.held || t.glob || t.kind == exists {
		return Cond{}, false
	}
	if t.kind == rng {
		if math.IsNaN(t.lo) || math.IsNaN(t.hi) || math.IsInf(t.lo, 1) || math.IsInf(t.hi, -1) {
			return Cond{}, false // no number is there (score:>=inf): left to the filter, which finds none
		}
		if t.lo == t.hi && t.incLo && t.incHi {
			return Cond{Field: f.Name, Number: true, Values: []string{formatNumber(t.lo)}}, true
		}
		return Cond{Field: f.Name, Number: true, Range: true, Lo: t.lo, Hi: t.hi, IncLo: t.incLo, IncHi: t.incHi}, true
	}
	v := t.text
	switch {
	case f.kind == addrField:
		if !t.addr.IsValid() {
			v = strings.ToLower(v) // a pseudonym
		} else if !t.addr.IsSingleIP() {
			return Cond{}, false // a network: log systems hold the address as text
		} else {
			v = t.addr.Addr().String()
		}
	case f.kind == boolField:
		v = t.low
	case f.canon != nil:
		v = f.canon(v)
	}
	return Cond{Field: f.Name, Values: []string{v}}, true
}
