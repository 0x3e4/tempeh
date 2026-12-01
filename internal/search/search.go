// Package search reads the query the decisions are searched with: Lucene's
// query syntax as Graylog and Kibana read it, with the field names log
// shipping gives a decision, so a query typed here finds the same decisions
// in Graylog.
//
//	sqlmap wp-login                     either word (OR is the default)
//	sqlmap AND country:CN               both
//	action:block AND NOT bot:Googlebot  NOT, or - and ! before a clause
//	+action:block wp-login              + requires a clause, as in Lucene
//	"python-requests/2.32"              a phrase
//	country:(CN OR RU)                  a field over a group
//	status:[400 TO 499] score:>=50      ranges on numbers
//	path:/wp-* ua:*curl*                * and ? match within a value
//	_exists_:bot                        the field is set
//
// Words without a field are searched for anywhere in what a person would
// search a decision for, as parts: sqlmap finds "sqlmap/1.8". A field's
// value is the whole value, as Graylog matches its fields: path:/wp-login.php
// is that path, path:/wp-* every path that starts so. Both ignore case.
// Where it parts from Lucene: a slash is a character like any other (no
// regular expressions), ~ and ^ are too (no fuzzy matches, no boosts), and a
// word that is an address (2001:db8::1) or a URL is a word, not a field.
package search

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxLen is the longest query, in bytes.
	MaxLen = 1000
	// maxTerms and maxDepth bound the work one query asks of every
	// decision it is matched against.
	maxTerms = 32
	maxDepth = 8
)

// Query is a parsed query. The zero Query, and Parse(""), match every
// decision.
type Query struct {
	src   string
	root  *group
	terms []*term // in the order they appear
	// now is what now in a time is (now-2h), loc the zone of a date written
	// without an offset.
	now time.Time
	loc *time.Location
}

type occur uint8

const (
	should occur = iota
	must
	mustNot
)

type clause struct {
	occur occur
	node  node // *group or *term
}

type node interface{ node() }

// group is one level of a query, as Lucene's BooleanQuery: it matches when
// every must clause matches, no mustNot clause does, and, without must
// clauses, one should clause at least. A group of mustNot clauses alone
// matches what none of them do, as Graylog reads NOT x.
type group struct{ clauses []clause }

type kind uint8

const (
	word   kind = iota // a word or phrase
	rng                // a range of numbers
	exists             // _exists_:field
)

type term struct {
	field *Field // nil: any of the text fields
	kind  kind
	text  string // the value, unescaped, as typed
	low   string // lowercase, for matching
	glob  bool   // low holds * or ? (escaped ones are kept out of it)
	pat   []patPart
	// The value's place in the query, to rewrite it (Rewrite).
	start, end int

	lo, hi       float64 // rng; ±Inf for an open end
	incLo, incHi bool
	addr         netip.Prefix // client_ip: an address or network
	// from and until are a time's rng: from inclusive, until exclusive, a
	// zero end open (time.go).
	from, until time.Time
}

func (*group) node() {}
func (*term) node()  {}

// Parse reads a query, its times from now in UTC.
func Parse(s string) (*Query, error) { return ParseIn(s, time.Now(), time.UTC) }

// ParseIn reads a query: now is what its times count from (now-2h), loc
// the zone of a date written without an offset (nil: UTC).
func ParseIn(s string, now time.Time, loc *time.Location) (*Query, error) {
	if len(s) > MaxLen {
		return nil, fmt.Errorf("the query is longer than %d characters", MaxLen)
	}
	if !utf8.ValidString(s) {
		return nil, errors.New("the query is not UTF-8")
	}
	if loc == nil {
		loc = time.UTC
	}
	p := &parser{s: s, q: &Query{src: s, now: now, loc: loc}}
	g, err := p.group(0, nil)
	if err != nil {
		return nil, err
	}
	if len(g.clauses) > 0 {
		p.q.root = g
	}
	return p.q, nil
}

// String is the query as it was typed.
func (q *Query) String() string {
	if q == nil {
		return ""
	}
	return q.src
}

// Empty reports whether the query matches every decision by having no
// clause at all.
func (q *Query) Empty() bool { return q == nil || q.root == nil }

// Picks reports whether the query names decisions rather than only leaving
// some out: NOT bot:Googlebot alone keeps almost every decision, so it does
// not pick what a shared link holds.
func (q *Query) Picks() bool { return !q.Empty() && picks(q.root) }

// picks: a node keeps only the decisions something names. A group does
// when one of its must clauses does or, without them, every should clause
// does (one that keeps all keeps all); * alone and NOT alone pick nothing.
func picks(n node) bool {
	switch n := n.(type) {
	case *term:
		if n.field != nil && n.field.kind == timeField {
			return false // a time keeps every decision of an hour, not some
		}
		return n.field != nil || n.kind != word || strings.Trim(n.low, "*") != ""
	case *group:
		required, optional, every := false, 0, true
		for _, c := range n.clauses {
			switch c.occur {
			case must:
				required = true
				if picks(c.node) {
					return true
				}
			case should:
				optional++
				every = every && picks(c.node)
			}
		}
		return !required && optional > 0 && every
	}
	return false
}

// Term is a value of the query: a word or phrase, alone or a field's.
type Term struct {
	// Field is the field's name as Graylog names it ("client_ip"), ""
	// for a word searched for anywhere.
	Field string
	Value string // unescaped
	// Pattern: the value holds * or ?.
	Pattern bool
}

func (t *term) public() Term {
	name := ""
	if t.field != nil {
		name = t.field.Name
	}
	return Term{Field: name, Value: t.text, Pattern: t.glob}
}

// Terms lists the query's words and phrases, in order.
func (q *Query) Terms() []Term {
	var out []Term
	if q != nil {
		for _, t := range q.terms {
			if t.kind == word {
				out = append(out, t.public())
			}
		}
	}
	return out
}

// Rewrite returns the query with values replaced: f returns the new value
// and true, or false to keep it. A new value is quoted where it needs to
// be, so it stays one value: a pattern replaced is a value, no pattern.
func (q *Query) Rewrite(f func(Term) (string, bool)) string {
	if q == nil {
		return ""
	}
	out, last := strings.Builder{}, 0
	for _, t := range q.terms {
		if t.kind != word {
			continue
		}
		v, ok := f(t.public())
		if !ok {
			continue
		}
		out.WriteString(q.src[last:t.start])
		if q.src[t.start] == '"' {
			// A phrase may touch the words around it: "a"b.
			out.WriteString(phrase(v))
		} else {
			out.WriteString(Quote(v))
		}
		last = t.end
	}
	out.WriteString(q.src[last:])
	return out.String()
}

// Quote makes v one value of a query: as it is when it can stand alone,
// else as a phrase. Graylog reads it the same way.
func Quote(v string) string {
	if v != "" && !strings.ContainsFunc(v, func(r rune) bool { return special(r) || strings.ContainsRune(`:\*?`, r) }) &&
		!keyword(v) && !strings.ContainsAny(v[:1], "+-!<>=[{") {
		return v
	}
	return phrase(v)
}

func phrase(v string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"` }

func keyword(s string) bool {
	return s == "AND" || s == "OR" || s == "NOT" || s == "TO" || s == "&&" || s == "||"
}

// special ends a word: white space, parentheses and quotes.
func special(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '(' || r == ')' || r == '"'
}

type parser struct {
	s string
	i int
	q *Query
}

type conj uint8

const (
	conjNone conj = iota
	conjAnd
	conjOr
)

type modifier uint8

const (
	modNone modifier = iota
	modReq
	modNot
)

// group reads clauses up to the end, or to the ) closing it (depth > 0).
// field is the field of a field group: country:(CN OR RU).
func (p *parser) group(depth int, field *Field) (*group, error) {
	g := &group{}
	c := conjNone
	for {
		p.space()
		if p.eof() {
			if depth > 0 {
				return nil, errors.New("a ( is not closed")
			}
			break
		}
		if p.peek() == ')' {
			if depth == 0 {
				return nil, fmt.Errorf("a ) at %d closes nothing", p.i+1)
			}
			p.i++
			break
		}
		if k, ok := p.conj(); ok {
			if len(g.clauses) == 0 || c != conjNone {
				return nil, fmt.Errorf("%s at %d needs a clause on either side", p.s[p.i-len(k):p.i], p.i-len(k)+1)
			}
			c = map[string]conj{"AND": conjAnd, "&&": conjAnd, "OR": conjOr, "||": conjOr}[k]
			continue
		}
		at := p.i
		m := p.modifier()
		p.space()
		if p.eof() || p.peek() == ')' {
			return nil, fmt.Errorf("%s at %d needs a clause after it", strings.TrimSpace(p.s[at:p.i]), at+1)
		}
		if _, ok := p.conjAhead(); ok {
			return nil, fmt.Errorf("%s at %d needs a clause after it", strings.TrimSpace(p.s[at:p.i]), at+1)
		}
		n, err := p.clause(depth, field)
		if err != nil {
			return nil, err
		}
		g.add(c, m, n)
		c = conjNone
	}
	if c != conjNone {
		return nil, errors.New("the query ends in AND or OR")
	}
	return g, nil
}

// add places a clause as Lucene's classic query parser does with OR the
// default operator: AND makes the clauses on both sides required, OR the
// one before optional again, + requires and NOT, - and ! exclude. So
// a AND b OR c reads as +a b c, as in Graylog: parentheses say otherwise.
func (g *group) add(c conj, m modifier, n node) {
	if len(g.clauses) > 0 {
		prev := &g.clauses[len(g.clauses)-1]
		switch {
		case c == conjAnd && prev.occur != mustNot:
			prev.occur = must
		case c == conjOr && prev.occur != mustNot:
			prev.occur = should
		}
	}
	o := should
	switch {
	case m == modNot:
		o = mustNot
	case m == modReq || c == conjAnd:
		o = must
	}
	g.clauses = append(g.clauses, clause{occur: o, node: n})
}

func (p *parser) eof() bool  { return p.i >= len(p.s) }
func (p *parser) peek() byte { return p.s[p.i] }

func (p *parser) space() {
	for !p.eof() && strings.IndexByte(" \t\n\r", p.peek()) >= 0 {
		p.i++
	}
}

// ends reports whether a word ends at i: the end, space or a parenthesis.
func (p *parser) ends(i int) bool {
	return i >= len(p.s) || strings.IndexByte(" \t\n\r()", p.s[i]) >= 0
}

func (p *parser) conjAhead() (string, bool) {
	for _, k := range []string{"AND", "OR", "&&", "||"} {
		if strings.HasPrefix(p.s[p.i:], k) && p.ends(p.i+len(k)) {
			return k, true
		}
	}
	return "", false
}

func (p *parser) conj() (string, bool) {
	k, ok := p.conjAhead()
	if ok {
		p.i += len(k)
	}
	return k, ok
}

func (p *parser) modifier() modifier {
	if strings.HasPrefix(p.s[p.i:], "NOT") && p.ends(p.i+3) {
		p.i += 3
		return modNot
	}
	// +, - and ! stand right before what they apply to: a word, a phrase
	// or a group. Alone they are a word, which word() refuses.
	if p.i+1 < len(p.s) && strings.IndexByte(" \t\n\r)", p.s[p.i+1]) < 0 {
		switch p.peek() {
		case '+':
			p.i++
			return modReq
		case '-', '!':
			p.i++
			return modNot
		}
	}
	return modNone
}

// clause reads a group, a phrase, a field's value or a word.
func (p *parser) clause(depth int, field *Field) (node, error) {
	switch p.peek() {
	case '(':
		if depth+1 > maxDepth {
			return nil, fmt.Errorf("more than %d groups inside each other", maxDepth)
		}
		p.i++
		return p.group(depth+1, field)
	case '"':
		return p.phrase(field)
	}
	if field == nil {
		if f, name, ok := p.fieldAhead(); ok {
			if f == nil && name != "_exists_" {
				return nil, notAField(name)
			}
			p.i += len(name) + 1
			if name == "_exists_" {
				return p.exists()
			}
			return p.value(depth, f)
		}
	}
	return p.word(field)
}

// fieldAhead reports a name: in front of the next word. A word that is an
// address or a URL has none; neither has a name that is not one (2001:db8).
func (p *parser) fieldAhead() (*Field, string, bool) {
	end := p.i
	for !p.ends(end) && p.s[end] != '"' {
		end++
	}
	w := p.s[p.i:end]
	colon := strings.IndexByte(w, ':')
	if colon <= 0 {
		return nil, "", false
	}
	if _, err := netip.ParseAddr(w); err == nil {
		return nil, "", false
	}
	if _, err := netip.ParsePrefix(w); err == nil {
		return nil, "", false
	}
	name := w[:colon]
	if strings.HasPrefix(w[colon:], "://") || !identifier(name) {
		return nil, "", false
	}
	return lookup(name), name, true
}

// identifier: a letter or _, then letters, digits, _ and dots; a header's
// name also has - (headers.x-forwarded-for). Hex such as fe80 (an address
// cut short) is one, but no field is named so: that is an error, saying
// what the fields are, rather than a word.
func identifier(s string) bool {
	if headerName(s) != "" {
		return true
	}
	for i, r := range s {
		switch {
		case r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || r == '.'):
		default:
			return false
		}
	}
	return s != ""
}

func (p *parser) exists() (node, error) {
	start := p.i
	for !p.ends(p.i) {
		p.i++
	}
	name := p.s[start:p.i]
	f := lookup(name)
	if f == nil {
		return nil, fmt.Errorf("_exists_:%s: %s is not a field", name, name)
	}
	return p.add(&term{field: f, kind: exists, text: name, start: start, end: p.i})
}

// value reads what follows field: a group, a phrase, a range, a comparison
// or a word.
func (p *parser) value(depth int, f *Field) (node, error) {
	if p.eof() || strings.IndexByte(" \t\n\r)", p.peek()) >= 0 {
		return nil, fmt.Errorf("%s: needs a value", f.Name)
	}
	switch p.peek() {
	case '(':
		if depth+1 > maxDepth {
			return nil, fmt.Errorf("more than %d groups inside each other", maxDepth)
		}
		p.i++
		return p.group(depth+1, f)
	case '"':
		return p.phrase(f)
	case '[', '{':
		return p.rangeOf(f)
	case '>', '<':
		return p.compare(f)
	}
	return p.word(f)
}

func (p *parser) phrase(f *Field) (node, error) {
	open := p.i
	p.i++
	var b strings.Builder
	for {
		if p.eof() {
			return nil, fmt.Errorf("the quote at %d is not closed", open+1)
		}
		c := p.peek()
		if c == '"' {
			p.i++
			break
		}
		if c == '\\' && p.i+1 < len(p.s) {
			p.i++
			c = p.peek()
		}
		b.WriteByte(c)
		p.i++
	}
	// A phrase is the words as they stand: no patterns in it.
	return p.newWord(f, b.String(), "", open, p.i)
}

// word reads a word up to space, a parenthesis or a quote: \ escapes the
// next character, * and ? match within a value.
func (p *parser) word(f *Field) (node, error) {
	start := p.i
	var text, pat strings.Builder
	glob := false
	for !p.ends(p.i) && p.peek() != '"' {
		c := p.peek()
		if c == '\\' && p.i+1 < len(p.s) {
			p.i++
			c = p.peek()
			text.WriteByte(c)
			pat.WriteByte('\\')
			pat.WriteByte(c)
			p.i++
			continue
		}
		if c == '*' || c == '?' {
			glob = true
		}
		text.WriteByte(c)
		pat.WriteByte(c)
		p.i++
	}
	if w := p.s[start:p.i]; w == "+" || w == "-" || w == "!" {
		return nil, fmt.Errorf("%s at %d stands right before a clause, without a space", w, start+1)
	}
	if !glob {
		return p.newWord(f, text.String(), "", start, p.i)
	}
	return p.newWord(f, text.String(), pat.String(), start, p.i)
}

// newWord makes a word's term; pattern, when set, is the value with * and
// ? as wildcards and escaped characters behind \.
func (p *parser) newWord(f *Field, text, pattern string, start, end int) (node, error) {
	t := &term{field: f, kind: word, text: text, low: strings.ToLower(text), start: start, end: end}
	if pattern != "" {
		t.glob = true
		t.pat = compile(strings.ToLower(pattern))
	}
	if f != nil && f.kind == timeField {
		if err := p.timeWord(t); err != nil {
			return nil, err
		}
	} else if f != nil {
		if err := f.check(t); err != nil {
			return nil, err
		}
	}
	return p.add(t)
}

func (p *parser) add(t *term) (node, error) {
	if len(p.q.terms) == maxTerms {
		return nil, fmt.Errorf("more than %d terms", maxTerms)
	}
	p.q.terms = append(p.q.terms, t)
	return t, nil
}

// rangeOf reads [lo TO hi], {lo TO hi} or a mix: [ and ] take their end,
// { and } leave it out, * leaves a side open.
func (p *parser) rangeOf(f *Field) (node, error) {
	start := p.i
	incLo := p.peek() == '['
	p.i++
	read := func() string {
		p.space()
		s := p.i
		for !p.eof() && strings.IndexByte(" \t\n\r]}", p.peek()) < 0 {
			p.i++
		}
		return p.s[s:p.i]
	}
	lo := read()
	if to := read(); to != "TO" {
		return nil, fmt.Errorf("%s: a range is [low TO high]", f.Name)
	}
	hi := read()
	p.space()
	if p.eof() || p.peek() != ']' && p.peek() != '}' {
		return nil, fmt.Errorf("%s: a range is [low TO high]", f.Name)
	}
	incHi := p.peek() == ']'
	p.i++
	t := &term{field: f, kind: rng, text: p.s[start:p.i], incLo: incLo, incHi: incHi, start: start, end: p.i}
	var err error
	if f.kind == timeField {
		if t.from, err = p.timeBound(f, lo, -1, incLo, true); err != nil {
			return nil, err
		}
		if t.until, err = p.timeBound(f, hi, 1, incHi, true); err != nil {
			return nil, err
		}
		return p.add(t)
	}
	if t.lo, err = f.bound(lo, -1); err != nil {
		return nil, err
	}
	if t.hi, err = f.bound(hi, 1); err != nil {
		return nil, err
	}
	return p.add(t)
}

// compare reads >n, >=n, <n and <=n.
func (p *parser) compare(f *Field) (node, error) {
	start := p.i
	op := p.s[p.i : p.i+1]
	p.i++
	if !p.eof() && p.peek() == '=' {
		op += "="
		p.i++
	}
	s := p.i
	for !p.ends(p.i) {
		p.i++
	}
	if f.kind == timeField {
		t := &term{field: f, kind: rng, text: p.s[start:p.i], start: start, end: p.i}
		var err error
		if op[0] == '>' {
			t.from, err = p.timeBound(f, p.s[s:p.i], -1, op == ">=", false)
		} else {
			t.until, err = p.timeBound(f, p.s[s:p.i], 1, op == "<=", false)
		}
		if err != nil {
			return nil, err
		}
		return p.add(t)
	}
	v, err := f.bound(p.s[s:p.i], 0)
	if err != nil {
		return nil, err
	}
	t := &term{field: f, kind: rng, text: p.s[start:p.i], lo: negInf, hi: posInf, start: start, end: p.i}
	switch op {
	case ">":
		t.lo = v
	case ">=":
		t.lo, t.incLo = v, true
	case "<":
		t.hi = v
	case "<=":
		t.hi, t.incHi = v, true
	}
	return p.add(t)
}

// bound reads one end of a range: a number, or * for none (side says
// which end, 0 for a comparison, which takes no *).
func (f *Field) bound(s string, side int) (float64, error) {
	if f.kind != numberField {
		return 0, fmt.Errorf("%s: ranges take numbers (%s)", f.Name, strings.Join(numberNames(), ", "))
	}
	if s == "*" && side != 0 {
		if side < 0 {
			return negInf, nil
		}
		return posInf, nil
	}
	v, err := f.number(s)
	if err != nil {
		return 0, err
	}
	return v, nil
}

func (f *Field) number(s string) (float64, error) {
	if f.Name == "asn" {
		s = strings.TrimPrefix(strings.ToUpper(s), "AS")
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v != v {
		return 0, fmt.Errorf("%s: %q is not a number", f.Name, s)
	}
	return v, nil
}
