package sigma

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/0x3e4/tempeh/internal/engine"
)

// selection is a named detection item (e.g. "selection", "filter_main").
type selection interface {
	eval(r *engine.Request) engine.Tri
}

// mapSelection: all field conditions must match.
type mapSelection []*fieldCond

func (s mapSelection) eval(r *engine.Request) engine.Tri {
	res := engine.True
	for _, c := range s {
		switch c.eval(r) {
		case engine.False:
			return engine.False
		case engine.Unknown:
			res = engine.Unknown
		}
	}
	return res
}

// anySelection: a list of maps, any of which may match.
type anySelection []selection

func (s anySelection) eval(r *engine.Request) engine.Tri {
	return evalOr(len(s), func(i int) engine.Tri { return s[i].eval(r) })
}

// node is a compiled condition expression.
type node interface {
	eval(r *engine.Request, phase engine.Phase) engine.Tri
}

type andNode []node
type orNode []node
type notNode struct{ n node }

// leaf references a selection. negated records whether the reference sits
// under an odd number of "not"s.
//
// During the request phase a selection that depends on the response status
// is Unknown. Under negation it is treated as not matching: filters such as
// "not sc-status: 404" exist to drop failed attempts from log alerts, but
// inline we want to stop the attempt before there is any outcome.
// Positive references stay Unknown, which defers the rule to the response
// phase.
type leaf struct {
	sel     selection
	negated bool
}

func (l *leaf) eval(r *engine.Request, phase engine.Phase) engine.Tri {
	res := l.sel.eval(r)
	if res == engine.Unknown && l.negated && phase == engine.PhaseRequest {
		return engine.False
	}
	return res
}

func (n andNode) eval(r *engine.Request, p engine.Phase) engine.Tri {
	res := engine.True
	for _, c := range n {
		switch c.eval(r, p) {
		case engine.False:
			return engine.False
		case engine.Unknown:
			res = engine.Unknown
		}
	}
	return res
}

func (n orNode) eval(r *engine.Request, p engine.Phase) engine.Tri {
	return evalOr(len(n), func(i int) engine.Tri { return n[i].eval(r, p) })
}

func (n notNode) eval(r *engine.Request, p engine.Phase) engine.Tri {
	switch n.n.eval(r, p) {
	case engine.True:
		return engine.False
	case engine.False:
		return engine.True
	}
	return engine.Unknown
}

func evalOr(n int, f func(int) engine.Tri) engine.Tri {
	res := engine.False
	for i := 0; i < n; i++ {
		switch f(i) {
		case engine.True:
			return engine.True
		case engine.Unknown:
			res = engine.Unknown
		}
	}
	return res
}

// condParser is a recursive-descent parser for Sigma conditions:
//
//	expr    = and { "or" and }
//	and     = unary { "and" unary }
//	unary   = "not" unary | primary
//	primary = "(" expr ")" | quant "of" target | identifier
//	quant   = "1" | "any" | "all" | number
//	target  = "them" | identifier-with-wildcards
type condParser struct {
	toks []string
	pos  int
	sels map[string]selection
}

func parseCondition(cond string, sels map[string]selection) (node, error) {
	if strings.Contains(cond, "|") {
		return nil, fmt.Errorf("aggregation conditions (\"| count() ...\") are not supported; use Sigma correlation rules")
	}
	p := &condParser{toks: tokenize(cond), sels: sels}
	n, err := p.expr(false)
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected %q in condition", p.toks[p.pos])
	}
	return n, nil
}

func tokenize(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case r == '(' || r == ')':
			flush()
			toks = append(toks, string(r))
		case unicode.IsSpace(r):
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return strings.ToLower(p.toks[p.pos])
	}
	return ""
}

func (p *condParser) expr(neg bool) (node, error) {
	first, err := p.and(neg)
	if err != nil {
		return nil, err
	}
	nodes := []node{first}
	for p.peek() == "or" {
		p.pos++
		n, err := p.and(neg)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 1 {
		return first, nil
	}
	return orNode(nodes), nil
}

func (p *condParser) and(neg bool) (node, error) {
	first, err := p.unary(neg)
	if err != nil {
		return nil, err
	}
	nodes := []node{first}
	for p.peek() == "and" {
		p.pos++
		n, err := p.unary(neg)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 1 {
		return first, nil
	}
	return andNode(nodes), nil
}

func (p *condParser) unary(neg bool) (node, error) {
	if p.peek() == "not" {
		p.pos++
		n, err := p.unary(!neg)
		if err != nil {
			return nil, err
		}
		return notNode{n}, nil
	}
	return p.primary(neg)
}

func (p *condParser) primary(neg bool) (node, error) {
	tok := p.peek()
	switch {
	case tok == "":
		return nil, fmt.Errorf("unexpected end of condition")
	case tok == "(":
		p.pos++
		n, err := p.expr(neg)
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing ')'")
		}
		p.pos++
		return n, nil
	case p.pos+1 < len(p.toks) && strings.ToLower(p.toks[p.pos+1]) == "of":
		return p.quantifier(neg)
	}
	name := p.toks[p.pos]
	p.pos++
	sel, ok := p.sels[name]
	if !ok {
		return nil, fmt.Errorf("condition references unknown selection %q", name)
	}
	return &leaf{sel: sel, negated: neg}, nil
}

func (p *condParser) quantifier(neg bool) (node, error) {
	quant := p.peek()
	p.pos += 2 // quantifier and "of"
	if p.pos >= len(p.toks) {
		return nil, fmt.Errorf("missing target after 'of'")
	}
	target := p.toks[p.pos]
	p.pos++

	var names []string
	for name := range p.sels {
		if strings.ToLower(target) == "them" {
			if !strings.HasPrefix(name, "_") {
				names = append(names, name)
			}
		} else if ok, _ := path.Match(target, name); ok {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%q matches no selection", target)
	}
	sort.Strings(names)
	nodes := make([]node, len(names))
	for i, name := range names {
		nodes[i] = &leaf{sel: p.sels[name], negated: neg}
	}

	switch quant {
	case "1", "any":
		return orNode(nodes), nil
	case "all":
		return andNode(nodes), nil
	}
	n, err := strconv.Atoi(quant)
	if err != nil || n < 1 {
		return nil, fmt.Errorf("invalid quantifier %q", quant)
	}
	return &atLeast{n: n, nodes: nodes}, nil
}

// atLeast implements "N of ...". Sigma keeps it for backwards compatibility.
type atLeast struct {
	n     int
	nodes []node
}

func (a *atLeast) eval(r *engine.Request, p engine.Phase) engine.Tri {
	hits, unknown := 0, 0
	for _, n := range a.nodes {
		switch n.eval(r, p) {
		case engine.True:
			hits++
		case engine.Unknown:
			unknown++
		}
	}
	switch {
	case hits >= a.n:
		return engine.True
	case hits+unknown >= a.n:
		return engine.Unknown
	}
	return engine.False
}
