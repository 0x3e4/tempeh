package openapi

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The JSON types a schema can ask for.
const (
	tNull = 1 << iota
	tBool
	tInteger
	tNumber // any number, integers included
	tString
	tArray
	tObject
)

var typeNames = map[string]int{"null": tNull, "boolean": tBool, "integer": tInteger, "number": tNumber,
	"string": tString, "array": tArray, "object": tObject}

// schema is a compiled JSON Schema: the keywords OpenAPI 3.0 and 3.1 use to
// describe requests. Annotations (format, examples, discriminator) are not
// checked; neither are external references, which accept anything.
type schema struct {
	never bool // the schema false
	types int  // 0: any type

	enum   []any
	konst  []any // nil or one value
	props  map[string]*schema
	order  []string // property names, sorted, for stable messages
	req    []string
	addl   *schema // nil: anything
	patt   []patternProp
	ro, wo bool // readOnly, writeOnly

	items      *schema
	prefix     []*schema
	minItems   int
	maxItems   int // -1: none
	uniqueItem bool

	minLen, maxLen int // maxLen -1: none
	pattern        *regexp.Regexp

	min, max     *big.Rat
	exMin, exMax *big.Rat
	multipleOf   *big.Rat

	minProps, maxProps int // maxProps -1: none

	allOf, anyOf, oneOf []*schema
	not                 *schema
}

type patternProp struct {
	re *regexp.Regexp
	s  *schema
}

// anything accepts every value.
var anything = &schema{maxItems: -1, maxLen: -1, maxProps: -1}

// compiler turns the schemas of one document into *schema, each JSON
// pointer once, so references (recursive ones too) share one compiled node.
type compiler struct {
	root  map[string]any
	v30   bool // OpenAPI 3.0: nullable, boolean exclusiveMinimum
	byRef map[string]*schema
	depth int
}

func (c *compiler) compile(v any) *schema {
	if c.depth > 64 {
		return anything
	}
	c.depth++
	defer func() { c.depth-- }()
	switch v := v.(type) {
	case bool:
		if v {
			return anything
		}
		return &schema{never: true}
	case map[string]any:
		return c.object(v)
	}
	return anything
}

func (c *compiler) ref(ref string) *schema {
	if s, ok := c.byRef[ref]; ok {
		return s
	}
	target, ok := resolve(c.root, ref)
	if !ok {
		c.byRef[ref] = anything
		return anything
	}
	m, ok := target.(map[string]any)
	if !ok {
		s := c.compile(target)
		c.byRef[ref] = s
		return s
	}
	// Placed before compiling, so a schema that refers to itself ends up
	// pointing at the node being filled in.
	s := &schema{maxItems: -1, maxLen: -1, maxProps: -1}
	c.byRef[ref] = s
	*s = *c.object(m)
	return s
}

func (c *compiler) object(m map[string]any) *schema {
	s := &schema{maxItems: -1, maxLen: -1, maxProps: -1}
	if r, ok := m["$ref"].(string); ok {
		t := c.ref(r)
		if c.v30 {
			return t // 3.0: what stands next to $ref is ignored
		}
		s.allOf = append(s.allOf, t)
	}
	switch t := m["type"].(type) {
	case string:
		s.types = typeNames[t]
	case []any:
		for _, n := range t {
			if n, ok := n.(string); ok {
				s.types |= typeNames[n]
			}
		}
	}
	if s.types&tInteger != 0 && s.types&tNumber != 0 {
		s.types &^= tInteger
	}
	if c.v30 && m["nullable"] == true && s.types != 0 {
		s.types |= tNull
	}
	if e, ok := m["enum"].([]any); ok {
		s.enum = e
		if c.v30 && m["nullable"] == true {
			s.enum = append(slices.Clip(e), nil)
		}
	}
	if k, ok := m["const"]; ok {
		s.konst = []any{k}
	}
	if p, ok := m["properties"].(map[string]any); ok {
		s.props = make(map[string]*schema, len(p))
		for name, ps := range p {
			s.props[name] = c.compile(ps)
			s.order = append(s.order, name)
		}
		sort.Strings(s.order)
	}
	if r, ok := m["required"].([]any); ok {
		for _, n := range r {
			if n, ok := n.(string); ok {
				s.req = append(s.req, n)
			}
		}
	}
	if a, ok := m["additionalProperties"]; ok {
		s.addl = c.compile(a)
	}
	if p, ok := m["patternProperties"].(map[string]any); ok {
		keys := make([]string, 0, len(p))
		for k := range p {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if re, err := regexp.Compile(k); err == nil {
				s.patt = append(s.patt, patternProp{re, c.compile(p[k])})
			}
		}
	}
	s.ro, s.wo = m["readOnly"] == true, m["writeOnly"] == true
	if p, ok := m["prefixItems"].([]any); ok {
		for _, it := range p {
			s.prefix = append(s.prefix, c.compile(it))
		}
	}
	switch it := m["items"].(type) {
	case []any: // 3.0 never had it, but draft 4 tuples turn up
		for _, x := range it {
			s.prefix = append(s.prefix, c.compile(x))
		}
	case nil:
	default:
		s.items = c.compile(it)
	}
	s.minItems, s.maxItems = intKw(m, "minItems", 0), intKw(m, "maxItems", -1)
	s.uniqueItem = m["uniqueItems"] == true
	s.minLen, s.maxLen = intKw(m, "minLength", 0), intKw(m, "maxLength", -1)
	if p, ok := m["pattern"].(string); ok {
		// ECMA-262 patterns mostly read the same in RE2. One that doesn't
		// compile (lookaheads, back references) is not checked.
		s.pattern, _ = regexp.Compile(p)
	}
	s.min, s.max = ratKw(m, "minimum"), ratKw(m, "maximum")
	switch c.v30 {
	case true:
		if m["exclusiveMinimum"] == true {
			s.exMin, s.min = s.min, nil
		}
		if m["exclusiveMaximum"] == true {
			s.exMax, s.max = s.max, nil
		}
	default:
		s.exMin, s.exMax = ratKw(m, "exclusiveMinimum"), ratKw(m, "exclusiveMaximum")
	}
	if r := ratKw(m, "multipleOf"); r != nil && r.Sign() > 0 {
		s.multipleOf = r
	}
	s.minProps, s.maxProps = intKw(m, "minProperties", 0), intKw(m, "maxProperties", -1)
	for _, kw := range []struct {
		name string
		dst  *[]*schema
	}{{"allOf", &s.allOf}, {"anyOf", &s.anyOf}, {"oneOf", &s.oneOf}} {
		if l, ok := m[kw.name].([]any); ok {
			for _, x := range l {
				*kw.dst = append(*kw.dst, c.compile(x))
			}
		}
	}
	if n, ok := m["not"]; ok {
		s.not = c.compile(n)
	}
	return s
}

func intKw(m map[string]any, k string, def int) int {
	r := ratKw(m, k)
	if r == nil || !r.IsInt() || r.Sign() < 0 || !r.Num().IsInt64() || r.Num().Int64() > math.MaxInt32 {
		return def
	}
	return int(r.Num().Int64())
}

func ratKw(m map[string]any, k string) *big.Rat {
	n, ok := m[k].(json.Number)
	if !ok {
		return nil
	}
	return ratOf(n)
}

// ratOf reads a JSON number exactly; nil if it isn't one or is absurdly
// long (a huge exponent would take big.Rat ages).
func ratOf(n json.Number) *big.Rat {
	s := string(n)
	if len(s) > 64 {
		return nil
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		if e, err := strconv.Atoi(s[i+1:]); err != nil || e > 400 || e < -400 {
			return nil
		}
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil
	}
	return r
}

// resolve follows a local reference (#/components/schemas/Pet).
func resolve(root map[string]any, ref string) (any, bool) {
	p, ok := strings.CutPrefix(ref, "#")
	if !ok {
		return nil, false
	}
	var cur any = root
	if p == "" {
		return cur, true
	}
	if !strings.HasPrefix(p, "/") {
		return nil, false
	}
	for _, tok := range strings.Split(p[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch c := cur.(type) {
		case map[string]any:
			if cur, ok = c[tok]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(c) {
				return nil, false
			}
			cur = c[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

// maxSteps bounds the work one value may cost: anyOf and oneOf try every
// branch, so nested ones multiply.
const maxSteps = 1 << 20

// maxDepth bounds how deep checking goes: values nested deeper, and
// schemas that refer to themselves without end.
const maxDepth = 128

// maxViolations is how many violations one request reports.
const maxViolations = 10

// validator checks one value against a schema. Paths name where in the
// value a violation is ("body.items[2].price").
type validator struct {
	request bool // readOnly properties are not required (or expected)
	steps   int
	depth   int
	out     []string
	quiet   int // inside anyOf/oneOf/not: only whether it matches counts
	failed  bool
	tooMuch bool
}

func (v *validator) fail(at, msg string) {
	v.failed = true
	if v.quiet > 0 || len(v.out) >= maxViolations {
		return
	}
	v.out = append(v.out, at+": "+msg)
}

// matches reports whether x matches s, recording nothing.
func (v *validator) matches(s *schema, x any, at string) bool {
	saved := v.failed
	v.failed = false
	v.quiet++
	v.check(s, x, at)
	v.quiet--
	ok := !v.failed
	v.failed = saved
	return ok
}

func (v *validator) check(s *schema, x any, at string) {
	if v.tooMuch {
		return
	}
	if v.steps++; v.steps > maxSteps || v.depth > maxDepth {
		v.tooMuch = true
		v.failed = true
		return
	}
	if s == anything {
		return
	}
	v.depth++
	defer func() { v.depth-- }()
	if s.never {
		v.fail(at, "is not allowed")
		return
	}
	t := typeOf(x)
	if s.types != 0 && !typeOK(s.types, t, x) {
		v.fail(at, "must be "+typeList(s.types))
		return
	}
	if s.konst != nil && !equal(s.konst[0], x) {
		v.fail(at, "must be "+short(s.konst[0]))
	}
	if s.enum != nil && !slices.ContainsFunc(s.enum, func(e any) bool { return equal(e, x) }) {
		v.fail(at, "must be one of "+shortList(s.enum))
	}
	switch x := x.(type) {
	case string:
		v.str(s, x, at)
	case json.Number:
		v.num(s, x, at)
	case []any:
		v.array(s, x, at)
	case map[string]any:
		v.object(s, x, at)
	}
	for _, a := range s.allOf {
		v.check(a, x, at)
	}
	if len(s.anyOf) > 0 && !slices.ContainsFunc(s.anyOf, func(a *schema) bool { return v.matches(a, x, at) }) {
		v.fail(at, "matches none of the schemas it may be ("+describe(s.anyOf)+")")
	}
	if len(s.oneOf) > 0 {
		n := 0
		for _, a := range s.oneOf {
			if v.matches(a, x, at) {
				n++
			}
		}
		switch {
		case n == 0:
			v.fail(at, "matches none of the schemas it may be ("+describe(s.oneOf)+")")
		case n > 1:
			v.fail(at, fmt.Sprintf("matches %d of the schemas it must match exactly one of", n))
		}
	}
	if s.not != nil && v.matches(s.not, x, at) {
		v.fail(at, "matches a schema it must not")
	}
}

func (v *validator) str(s *schema, x, at string) {
	if s.minLen > 0 || s.maxLen >= 0 {
		n := utf8.RuneCountInString(x)
		if n < s.minLen {
			v.fail(at, fmt.Sprintf("is shorter than %d characters", s.minLen))
		}
		if s.maxLen >= 0 && n > s.maxLen {
			v.fail(at, fmt.Sprintf("is longer than %d characters", s.maxLen))
		}
	}
	if s.pattern != nil && !s.pattern.MatchString(x) {
		v.fail(at, "does not match "+clip(s.pattern.String(), 80))
	}
}

func (v *validator) num(s *schema, x json.Number, at string) {
	if s.min == nil && s.max == nil && s.exMin == nil && s.exMax == nil && s.multipleOf == nil {
		return
	}
	r := ratOf(x)
	if r == nil {
		v.fail(at, "is not a number tempeh can compare")
		return
	}
	if s.min != nil && r.Cmp(s.min) < 0 {
		v.fail(at, "is less than "+s.min.RatString())
	}
	if s.max != nil && r.Cmp(s.max) > 0 {
		v.fail(at, "is more than "+s.max.RatString())
	}
	if s.exMin != nil && r.Cmp(s.exMin) <= 0 {
		v.fail(at, "must be more than "+s.exMin.RatString())
	}
	if s.exMax != nil && r.Cmp(s.exMax) >= 0 {
		v.fail(at, "must be less than "+s.exMax.RatString())
	}
	if s.multipleOf != nil && !new(big.Rat).Quo(r, s.multipleOf).IsInt() {
		v.fail(at, "is not a multiple of "+s.multipleOf.RatString())
	}
}

func (v *validator) array(s *schema, x []any, at string) {
	if len(x) < s.minItems {
		v.fail(at, fmt.Sprintf("has fewer than %d items", s.minItems))
	}
	if s.maxItems >= 0 && len(x) > s.maxItems {
		v.fail(at, fmt.Sprintf("has more than %d items", s.maxItems))
	}
	for i, it := range x {
		var is *schema
		switch {
		case i < len(s.prefix):
			is = s.prefix[i]
		case s.items != nil:
			is = s.items
		default:
			continue
		}
		v.check(is, it, at+"["+strconv.Itoa(i)+"]")
		if v.tooMuch || len(v.out) >= maxViolations && v.quiet == 0 || v.failed && v.quiet > 0 {
			return
		}
	}
	if s.uniqueItem && len(x) <= 1000 {
		for i := range x {
			for j := i + 1; j < len(x); j++ {
				if v.steps++; equal(x[i], x[j]) {
					v.fail(at, fmt.Sprintf("has the same item twice (%d and %d)", i, j))
					return
				}
			}
		}
	}
}

func (v *validator) object(s *schema, x map[string]any, at string) {
	if len(x) < s.minProps {
		v.fail(at, fmt.Sprintf("has fewer than %d properties", s.minProps))
	}
	if s.maxProps >= 0 && len(x) > s.maxProps {
		v.fail(at, fmt.Sprintf("has more than %d properties", s.maxProps))
	}
	for _, r := range s.req {
		if _, ok := x[r]; ok {
			continue
		}
		if p := s.props[r]; v.request && p != nil && p.ro {
			continue // the server fills it in
		}
		v.fail(join(at, r), "is required")
	}
	keys := make([]string, 0, len(x))
	for k := range x {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// A key that is a declared property only without case ("ROLE" for
	// role) would pass unchecked as an additional property, while Go's
	// encoding/json, Newtonsoft and System.Text.Json bind it to the
	// property: the value the upstream uses would be one never checked.
	var folded map[string]string
	if v.request && len(s.props) > 0 {
		folded = make(map[string]string, len(s.props))
		for name := range s.props {
			folded[fold(name)] = name
		}
	}
	for _, k := range keys {
		ps, known := s.props[k]
		if known {
			v.check(ps, x[k], join(at, k))
		} else if name, ok := folded[fold(k)]; ok {
			v.fail(join(at, k), "differs from property "+clip(name, 64)+" only in case")
		}
		for _, p := range s.patt {
			if p.re.MatchString(k) {
				known = true
				v.check(p.s, x[k], join(at, k))
			}
		}
		if !known && s.addl != nil {
			if s.addl.never {
				v.fail(join(at, k), "is not a property it may have")
			} else {
				v.check(s.addl, x[k], join(at, k))
			}
		}
		if v.tooMuch || len(v.out) >= maxViolations && v.quiet == 0 || v.failed && v.quiet > 0 {
			return
		}
	}
}

func join(at, name string) string {
	return at + "." + clip(name, 64)
}

// fold maps s to one spelling per Unicode simple case folding (as in
// internal/mcp): "ROLE", "Role" and "role" fold alike, and so do "K" and
// the Kelvin sign.
func fold(s string) string {
	var b strings.Builder
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			m = min(m, f)
		}
		b.WriteRune(m)
	}
	return b.String()
}

func typeOf(x any) int {
	switch x := x.(type) {
	case nil:
		return tNull
	case bool:
		return tBool
	case json.Number:
		if isInteger(x) {
			return tInteger
		}
		return tNumber
	case string:
		return tString
	case []any:
		return tArray
	case map[string]any:
		return tObject
	}
	return 0
}

func typeOK(want, got int, x any) bool {
	if want&got != 0 {
		return true
	}
	return got == tInteger && want&tNumber != 0
}

// isInteger reports whether a JSON number has no fraction: 1, 1.0 and 1e3
// are integers in JSON Schema.
func isInteger(n json.Number) bool {
	s := string(n)
	if !strings.ContainsAny(s, ".eE") {
		return true
	}
	r := ratOf(n)
	return r != nil && r.IsInt()
}

func typeList(t int) string {
	var names []string
	for _, n := range []struct {
		bit  int
		name string
	}{{tObject, "an object"}, {tArray, "an array"}, {tString, "a string"}, {tInteger, "an integer"},
		{tNumber, "a number"}, {tBool, "true or false"}, {tNull, "null"}} {
		if t&n.bit != 0 {
			names = append(names, n.name)
		}
	}
	if len(names) == 1 {
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

func describe(l []*schema) string {
	var names []string
	for _, s := range l {
		for i := 0; i < 8 && s.types == 0 && len(s.allOf) == 1 && len(s.req) == 0; i++ {
			s = s.allOf[0] // a $ref in 3.1
		}
		switch {
		case s.types != 0:
			names = append(names, typeList(s.types))
		case len(s.req) > 0:
			names = append(names, "an object with "+clip(strings.Join(s.req, ", "), 60))
		default:
			names = append(names, "a schema")
		}
	}
	return clip(strings.Join(names, "; "), 160)
}

// equal compares JSON values; numbers by value.
func equal(a, b any) bool {
	switch a := a.(type) {
	case json.Number:
		bn, ok := b.(json.Number)
		if !ok {
			return false
		}
		if a == bn {
			return true
		}
		ra, rb := ratOf(a), ratOf(bn)
		return ra != nil && rb != nil && ra.Cmp(rb) == 0
	case []any:
		bl, ok := b.([]any)
		if !ok || len(a) != len(bl) {
			return false
		}
		for i := range a {
			if !equal(a[i], bl[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		bm, ok := b.(map[string]any)
		if !ok || len(a) != len(bm) {
			return false
		}
		for k, av := range a {
			bv, ok := bm[k]
			if !ok || !equal(av, bv) {
				return false
			}
		}
		return true
	}
	return a == b
}

func short(x any) string {
	b, err := json.Marshal(x)
	if err != nil {
		return "?"
	}
	return clip(string(b), 40)
}

func shortList(l []any) string {
	var parts []string
	for i, x := range l {
		if i == 8 {
			parts = append(parts, fmt.Sprintf("... (%d in all)", len(l)))
			break
		}
		parts = append(parts, short(x))
	}
	return strings.Join(parts, ", ")
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}
