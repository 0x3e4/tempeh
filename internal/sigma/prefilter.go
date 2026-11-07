package sigma

import (
	"fmt"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/engine"
)

// The prefilter skips Sigma rules that cannot match a request. For each
// rule it works out literals one of which must be in a field's values for
// the rule to be true at all, and one Aho–Corasick pass per field and
// request finds every such literal of every rule at once. A rule none of
// whose literals is there is false without being evaluated.
//
// The result is the same as evaluating the rule: literals are only taken
// from what must hold for the rule to be true (never from under "not"), a
// field whose value is unknown (the status before the response) counts as
// having every literal, and a condition without a literal it requires
// (a regex without one, a number, a CIDR, a null check) makes the rule
// always evaluated.

// atom is a literal that must occur in one of a field's values; cased: in
// the values as sent, otherwise in their lowercase forms.
type atom struct {
	field string
	cased bool
	lit   string
}

// need is what must hold for a condition to be true: one of its atoms
// occurs. nil: nothing known, the condition is evaluated.
type need []atom

// best picks, of what each of several conditions that must all hold
// needs, the requirement least likely to be met by an everyday request:
// none on a field of few values (the method, the status: GET is in most
// requests), then the longest shortest literal (up to 8 bytes, beyond
// which all are rare), then the fewest atoms.
func best(needs []need) need {
	var out need
	for _, n := range needs {
		if n != nil && (out == nil || better(n, out)) {
			out = n
		}
	}
	return out
}

func better(a, b need) bool {
	if wa, wb := weak(a), weak(b); wa != wb {
		return !wa
	}
	if sa, sb := min(shortest(a), 8), min(shortest(b), 8); sa != sb {
		return sa > sb
	}
	return len(a) < len(b)
}

// weakFields have so few values that a literal on them filters little.
var weakFields = map[string]bool{"method": true, "status": true, "proto": true}

func weak(n need) bool {
	for _, a := range n {
		if weakFields[a.field] {
			return true
		}
	}
	return false
}

func shortest(n need) int {
	m := 1 << 30
	for _, a := range n {
		m = min(m, len(a.lit))
	}
	return m
}

// union is what one of several conditions needs: any of their atoms.
// nil if one of them needs nothing known.
func union(needs []need) need {
	if len(needs) == 0 {
		return nil
	}
	var out need
	for _, n := range needs {
		if n == nil {
			return nil
		}
		out = append(out, n...)
	}
	return out
}

// minLiteral: a literal a value must contain; an empty one says nothing.
// Short ones still filter, and best prefers longer ones where it can.
const minLiteral = 1

func (c *fieldCond) need() need {
	if c.exists != nil || c.isNull || len(c.matchers) == 0 || c.field == "" {
		return nil
	}
	var each []need
	for _, m := range c.matchers {
		lit, cased, ok := literalOf(m)
		var n need
		if ok {
			n = need{{field: c.field, cased: cased, lit: lit}}
		}
		each = append(each, n)
	}
	if c.all {
		return best(each) // every matcher must match
	}
	return union(each)
}

// literalOf is a literal a value must contain for m to match it.
func literalOf(m valueMatcher) (lit string, cased, ok bool) {
	switch m := m.(type) {
	case *strMatcher:
		return m.needle, m.cased, len(m.needle) >= minLiteral
	case *globMatcher:
		for _, s := range m.segs {
			if len(s) > len(lit) {
				lit = s
			}
		}
		return lit, m.cased, len(lit) >= minLiteral
	case *reMatcher:
		return regexLiteral(m.re.String())
	}
	return "", false, false
}

// regexLiteral is a literal every match of the regex contains, if it can
// tell. Case-insensitive literals are compared lowercased, which is only
// sound where RE2's folding and strings.ToLower agree: ASCII without k and
// s (RE2 folds k with the Kelvin sign and s with the long s).
func regexLiteral(expr string) (string, bool, bool) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return "", false, false
	}
	n := reNeed(re.Simplify(), 0)
	if len(n) != 1 { // a single literal: a union of several is not one value
		return "", false, false
	}
	return n[0].lit, n[0].cased, true
}

// reNeed is what every match of re contains: one of the atoms (field left
// empty). nil: nothing known.
func reNeed(re *syntax.Regexp, depth int) need {
	if depth > 32 {
		return nil
	}
	switch re.Op {
	case syntax.OpLiteral:
		lit := string(re.Rune)
		if re.Flags&syntax.FoldCase == 0 {
			if len(lit) < minLiteral {
				return nil
			}
			return need{{cased: true, lit: lit}}
		}
		lower := strings.ToLower(lit)
		for i := 0; i < len(lower); i++ {
			if c := lower[i]; c >= utf8.RuneSelf || c == 'k' || c == 's' {
				return nil
			}
		}
		if len(lower) < minLiteral {
			return nil
		}
		return need{{lit: lower}}
	case syntax.OpCapture:
		return reNeed(re.Sub[0], depth+1)
	case syntax.OpPlus:
		return reNeed(re.Sub[0], depth+1)
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return reNeed(re.Sub[0], depth+1)
		}
	case syntax.OpConcat:
		var each []need
		for _, s := range re.Sub {
			each = append(each, reNeed(s, depth+1))
		}
		return best(each)
	case syntax.OpAlternate:
		var each []need
		for _, s := range re.Sub {
			each = append(each, reNeed(s, depth+1))
		}
		return union(each)
	}
	return nil
}

func (s mapSelection) need() need {
	var each []need
	for _, c := range s {
		each = append(each, c.need())
	}
	return best(each)
}

func (s anySelection) need() need {
	var each []need
	for _, x := range s {
		each = append(each, selNeed(x))
	}
	return union(each)
}

func (k *keywordCond) need() need {
	var each []need
	for _, m := range k.matchers {
		lit, cased, ok := literalOf(m)
		var n need
		if ok {
			n = need{{field: keywordField, cased: cased, lit: lit}}
		}
		each = append(each, n)
	}
	return union(each)
}

func selNeed(s selection) need {
	switch s := s.(type) {
	case mapSelection:
		return s.need()
	case anySelection:
		return s.need()
	case *keywordCond:
		return s.need()
	}
	return nil
}

func nodeNeed(n node) need {
	switch n := n.(type) {
	case *leaf:
		if n.negated {
			return nil
		}
		return selNeed(n.sel)
	case andNode:
		var each []need
		for _, c := range n {
			each = append(each, nodeNeed(c))
		}
		return best(each)
	case orNode:
		var each []need
		for _, c := range n {
			each = append(each, nodeNeed(c))
		}
		return union(each)
	case *atLeast:
		if n.n < 1 {
			return nil
		}
		var each []need
		for _, c := range n.nodes {
			each = append(each, nodeNeed(c))
		}
		return union(each) // at least one of them holds
	}
	return nil // notNode, and anything else
}

// keywordField names the keyword haystack among the fields.
const keywordField = "\x00keywords"

// Prefilter is the shared automaton of the Sigma rules of one rule set.
type Prefilter struct {
	groups []*group
	atoms  int
	key    string // the request memo the scan is kept under
}

// group is the literals of one field, in one letter case.
type group struct {
	field    string
	cased    bool
	get      getter
	ac       *automaton
	ids      []int    // pattern -> atom id
	patterns []string // the literals, for tests and people
}

// Link ties the Sigma rules of a rule set together when it is built: each
// correlation to the rules it refers to (an issue for each it cannot
// find), and every rule to one prefilter. A Sigma rule that is not linked
// is always evaluated, and a correlation that is not never matches.
func Link(rules []engine.Rule) (*Prefilter, []Issue) {
	issues := linkCorrelations(rules)
	return linkPrefilter(rules), issues
}

func linkPrefilter(rules []engine.Rule) *Prefilter {
	type key struct {
		field string
		cased bool
		lit   string
	}
	p := &Prefilter{}
	ids := map[key]int{}
	type lits struct {
		get  getter
		pats []string
		ids  []int
	}
	byGroup := map[[2]string]*lits{}
	var order [][2]string
	var linked []*rule
	for _, r := range rules {
		sr, ok := r.(*rule)
		if !ok {
			continue
		}
		n := nodeNeed(sr.cond)
		readable := n != nil
		for _, a := range n {
			if a.field != keywordField && getterOf(sr.cond, a.field) == nil {
				readable = false // cannot happen: every atom comes from a condition
			}
		}
		if !readable {
			sr.pre, sr.atoms = nil, nil
			continue
		}
		sr.atoms = sr.atoms[:0]
		for _, a := range n {
			k := key{a.field, a.cased, a.lit}
			id, seen := ids[k]
			if !seen {
				id = p.atoms
				p.atoms++
				ids[k] = id
				gk := [2]string{a.field, map[bool]string{true: "c", false: "l"}[a.cased]}
				g := byGroup[gk]
				if g == nil {
					g = &lits{get: getterOf(sr.cond, a.field)}
					byGroup[gk] = g
					order = append(order, gk)
				}
				g.pats = append(g.pats, a.lit)
				g.ids = append(g.ids, id)
			}
			sr.atoms = append(sr.atoms, id)
		}
		linked = append(linked, sr)
	}
	sort.Slice(order, func(i, j int) bool { return order[i][0]+order[i][1] < order[j][0]+order[j][1] })
	for _, gk := range order {
		l := byGroup[gk]
		get := l.get
		if gk[0] == keywordField {
			get = keywords
		}
		p.groups = append(p.groups, &group{field: gk[0], cased: gk[1] == "c", get: get, ac: newAutomaton(l.pats), ids: l.ids, patterns: l.pats})
	}
	p.key = fmt.Sprintf("sigma.prefilter.%p", p)
	for _, sr := range linked {
		sr.pre = p
	}
	return p
}

// scan is which atoms a request has: a bit per atom. A field whose value
// is unknown has them all.
func (p *Prefilter) scan(r *engine.Request) []uint64 {
	bits := make([]uint64, (p.atoms+63)/64)
	set := func(id int) { bits[id/64] |= 1 << (id % 64) }
	for _, g := range p.groups {
		vals, known := g.get(r)
		if !known {
			for _, id := range g.ids {
				set(id)
			}
			continue
		}
		hay := vals.Lower
		if g.cased {
			hay = vals.Raw
		}
		for _, v := range hay {
			g.ac.find(v, func(pat int) { set(g.ids[pat]) })
		}
	}
	return bits
}

// may reports whether a rule with these atoms can match the request.
func (p *Prefilter) may(r *engine.Request, phase engine.Phase, atoms []int) bool {
	key := p.key
	if phase != engine.PhaseRequest {
		key += ".response" // the status is known now
	}
	bits := r.MemoAny(key, func(r *engine.Request) any { return p.scan(r) }).([]uint64)
	for _, id := range atoms {
		if bits[id/64]&(1<<(id%64)) != 0 {
			return true
		}
	}
	return false
}

// Atoms is how many literals the prefilter looks for.
func (p *Prefilter) Atoms() int { return p.atoms }

// getterOf finds how a rule reads field: the getter of one of its
// conditions on it.
func getterOf(n node, field string) getter {
	var found getter
	var walkSel func(s selection)
	walkSel = func(s selection) {
		switch s := s.(type) {
		case mapSelection:
			for _, c := range s {
				if found == nil && c.field == field {
					found = c.get
				}
			}
		case anySelection:
			for _, x := range s {
				walkSel(x)
			}
		}
	}
	var walk func(n node)
	walk = func(n node) {
		switch n := n.(type) {
		case *leaf:
			walkSel(n.sel)
		case andNode:
			for _, c := range n {
				walk(c)
			}
		case orNode:
			for _, c := range n {
				walk(c)
			}
		case notNode:
			walk(n.n)
		case *atLeast:
			for _, c := range n.nodes {
				walk(c)
			}
		}
	}
	walk(n)
	return found
}
