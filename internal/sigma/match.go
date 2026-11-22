package sigma

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/0x3e4/tempeh/internal/engine"
)

// valueMatcher tests one candidate string. lower is s lowercased, computed
// once per field so case-insensitive matchers don't redo it.
type valueMatcher interface {
	match(s, lower string) bool
}

// fieldCond is one "field|modifiers: value(s)" entry of a selection.
type fieldCond struct {
	field    string // what get reads (the field's target), for the prefilter
	name     string // the field as the rule names it (cs-uri-query), for Reads
	get      getter
	presence getter // for null and |exists
	matchers []valueMatcher
	all      bool // |all: every value must match (default: any)
	isNull   bool // value null: field must be empty
	exists   *bool
}

func (c *fieldCond) eval(r *engine.Request) engine.Tri {
	get := c.get
	if c.exists != nil || c.isNull {
		get = c.presence
	}
	vals, known := get(r)
	if !known {
		return engine.Unknown
	}
	empty := true
	for _, v := range vals.Raw {
		if v != "" {
			empty = false
			break
		}
	}
	if c.exists != nil {
		return tri(*c.exists == !empty)
	}
	if c.isNull {
		return tri(empty)
	}
	for _, m := range c.matchers {
		hit := false
		for i, v := range vals.Raw {
			if m.match(v, vals.Lower[i]) {
				hit = true
				break
			}
		}
		if hit && !c.all {
			return engine.True
		}
		if !hit && c.all {
			return engine.False
		}
	}
	return tri(c.all)
}

func tri(b bool) engine.Tri {
	if b {
		return engine.True
	}
	return engine.False
}

type strMatcher struct {
	kind   string // equals | contains | startswith | endswith
	needle string // already lowercased unless cased
	cased  bool
}

func (m *strMatcher) match(s, lower string) bool {
	h := lower
	if m.cased {
		h = s
	}
	switch m.kind {
	case "contains":
		return strings.Contains(h, m.needle)
	case "startswith":
		return strings.HasPrefix(h, m.needle)
	case "endswith":
		return strings.HasSuffix(h, m.needle)
	}
	return h == m.needle
}

// globMatcher matches Sigma '*' wildcards without regular expressions:
// the first segment is a prefix, the last a suffix, and the ones between
// must appear in order. This is linear in the input, unlike a backtracking
// match of a "^.*a.*b.*$" regex.
type globMatcher struct {
	segs  []string // len >= 2; first/last may be "" (leading/trailing '*')
	cased bool
}

func (m *globMatcher) match(s, lower string) bool {
	h := lower
	if m.cased {
		h = s
	}
	first, last := m.segs[0], m.segs[len(m.segs)-1]
	if !strings.HasPrefix(h, first) {
		return false
	}
	h = h[len(first):]
	if len(h) < len(last) || !strings.HasSuffix(h, last) {
		return false
	}
	h = h[:len(h)-len(last)]
	for _, seg := range m.segs[1 : len(m.segs)-1] {
		i := strings.Index(h, seg)
		if i < 0 {
			return false
		}
		h = h[i+len(seg):]
	}
	return true
}

type reMatcher struct{ re *regexp.Regexp }

func (m *reMatcher) match(s, _ string) bool { return m.re.MatchString(s) }

type cidrMatcher struct{ prefix netip.Prefix }

func (m *cidrMatcher) match(s, _ string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && m.prefix.Contains(a.Unmap())
}

type numMatcher struct {
	op string
	n  float64
}

func (m *numMatcher) match(s, _ string) bool {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return false
	}
	switch m.op {
	case "gt":
		return v > m.n
	case "gte":
		return v >= m.n
	case "lt":
		return v < m.n
	}
	return v <= m.n
}

// compileField builds a fieldCond from a detection key ("field|mod|mod")
// and its value (scalar, list or null).
func compileField(key string, value any, fieldMap map[string]string) (*fieldCond, error) {
	parts := strings.Split(key, "|")
	get, presence, err := resolveField(parts[0], fieldMap)
	if err != nil {
		return nil, err
	}
	c := &fieldCond{field: fieldKey(parts[0], fieldMap), name: parts[0], get: get, presence: presence}

	var kind, encoding string
	var cased bool
	var reFlags []string
	for _, mod := range parts[1:] {
		switch mod {
		case "contains", "startswith", "endswith", "re", "cidr", "gt", "gte", "lt", "lte", "exists":
			if kind != "" {
				return nil, fmt.Errorf("%s: conflicting modifiers %q and %q", key, kind, mod)
			}
			kind = mod
		case "all":
			c.all = true
		case "cased":
			cased = true
		case "base64", "base64offset":
			encoding = mod
		case "i", "m", "s":
			reFlags = append(reFlags, mod)
		default:
			// windash, wide/utf16*, expand, fieldref: Windows- or
			// SIEM-specific, not meaningful for HTTP requests (yet).
			return nil, fmt.Errorf("%s: unsupported modifier %q", key, mod)
		}
	}
	if parts[0] == "" && kind == "" {
		kind = "contains" // keywords are substring searches
	}
	if len(reFlags) > 0 && kind != "re" {
		return nil, fmt.Errorf("%s: regex flags without |re", key)
	}

	values, isList := value.([]any)
	if !isList {
		values = []any{value}
	}
	if kind == "exists" {
		b, ok := value.(bool)
		if !ok {
			return nil, fmt.Errorf("%s: |exists needs true or false", key)
		}
		c.exists = &b
		return c, nil
	}
	if len(values) == 1 && values[0] == nil {
		c.isNull = true
		return c, nil
	}

	for _, v := range values {
		if v == nil {
			return nil, fmt.Errorf("%s: null inside a value list is not supported", key)
		}
		s := scalarString(v)
		switch kind {
		case "re":
			flags := strings.Join(reFlags, "")
			if flags != "" {
				s = "(?" + flags + ")" + s
			}
			re, err := regexp.Compile(s)
			if err != nil {
				// Go uses RE2: no lookarounds or backreferences.
				return nil, fmt.Errorf("%s: regex not supported by RE2: %v", key, err)
			}
			c.matchers = append(c.matchers, &reMatcher{re})
		case "cidr":
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", key, err)
			}
			c.matchers = append(c.matchers, &cidrMatcher{p.Masked()})
		case "gt", "gte", "lt", "lte":
			n, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return nil, fmt.Errorf("%s: %q is not a number", key, s)
			}
			c.matchers = append(c.matchers, &numMatcher{kind, n})
		default:
			ms, err := stringMatchers(kind, encoding, s, cased)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", key, err)
			}
			c.matchers = append(c.matchers, ms...)
		}
	}
	return c, nil
}

func scalarString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case int:
		return strconv.Itoa(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// stringMatchers handles plain values with Sigma wildcards (* and ?, escaped
// with a backslash) and the base64 transformations.
func stringMatchers(kind, encoding, value string, cased bool) ([]valueMatcher, error) {
	var needles []string
	switch encoding {
	case "base64":
		needles = []string{base64.StdEncoding.EncodeToString([]byte(value))}
		cased = true
	case "base64offset":
		needles = base64Offsets(value)
		cased = true
	default:
		needles = []string{value}
	}
	var out []valueMatcher
	for _, n := range needles {
		p := parseWildcards(n)
		if !cased {
			p.lit = strings.ToLower(p.lit)
			for i := range p.segs {
				p.segs[i] = strings.ToLower(p.segs[i])
			}
		}
		if !p.star && !p.question {
			k := kind
			if k == "" {
				k = "equals"
			}
			out = append(out, &strMatcher{kind: k, needle: p.lit, cased: cased})
			continue
		}
		if !p.question {
			segs := p.segs
			switch kind {
			case "contains":
				segs = append(append([]string{""}, segs...), "")
			case "startswith":
				segs = append(segs, "")
			case "endswith":
				segs = append([]string{""}, segs...)
			}
			out = append(out, &globMatcher{segs: segs, cased: cased})
			continue
		}
		// '?' needs a regex. Anchor only the ends that must be anchored: a
		// leading ".*" would make the matcher try every start position.
		pattern := p.pattern
		switch kind {
		case "contains":
		case "startswith":
			pattern = "^" + pattern
		case "endswith":
			pattern = pattern + "$"
		default:
			pattern = "^" + pattern + "$"
		}
		flags := "(?s)"
		if !cased {
			flags = "(?si)"
		}
		re, err := regexp.Compile(flags + pattern)
		if err != nil {
			return nil, err
		}
		out = append(out, &reMatcher{re})
	}
	return out, nil
}

// wildcard is a parsed Sigma value.
type wildcard struct {
	lit      string   // unescaped value without wildcards
	segs     []string // literal parts between unescaped '*'
	star     bool     // contains an unescaped '*'
	question bool     // contains an unescaped '?'
	pattern  string   // equivalent regex body
}

// parseWildcards unescapes a Sigma value: '*' matches any run of
// characters, '?' one character, and a backslash escapes either.
func parseWildcards(v string) wildcard {
	var w wildcard
	var lit, seg, re strings.Builder
	for i := 0; i < len(v); i++ {
		ch := v[i]
		if ch == '\\' && i+1 < len(v) && strings.IndexByte(`*?\`, v[i+1]) >= 0 {
			i++
			ch = v[i]
			lit.WriteByte(ch)
			seg.WriteByte(ch)
			re.WriteString(regexp.QuoteMeta(string(ch)))
			continue
		}
		switch ch {
		case '*':
			w.star = true
			w.segs = append(w.segs, seg.String())
			seg.Reset()
			re.WriteString(".*")
		case '?':
			w.question = true
			seg.WriteByte(ch)
			re.WriteString(".")
		default:
			lit.WriteByte(ch)
			seg.WriteByte(ch)
			re.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	w.segs = append(w.segs, seg.String())
	w.lit, w.pattern = lit.String(), re.String()
	return w
}

// base64Offsets returns the three base64 encodings of value as it would
// appear at each byte offset inside a larger encoded string (the Sigma
// base64offset modifier).
func base64Offsets(value string) []string {
	start := []int{0, 2, 3}
	endTrim := []int{0, 3, 2}
	out := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + value))
		end := len(enc) - endTrim[(len(value)+i)%3]
		if start[i] < end {
			out = append(out, enc[start[i]:end])
		}
	}
	return out
}

// keywordCond matches Sigma keyword lists against the access-log haystack.
type keywordCond struct {
	matchers []valueMatcher
}

func (k *keywordCond) eval(r *engine.Request) engine.Tri {
	vals, _ := keywords(r)
	for i, v := range vals.Raw {
		for _, m := range k.matchers {
			if m.match(v, vals.Lower[i]) {
				return engine.True
			}
		}
	}
	return engine.False
}

func compileKeywords(values []any) (*keywordCond, error) {
	k := &keywordCond{}
	for _, v := range values {
		if _, isMap := v.(map[string]any); isMap {
			return nil, fmt.Errorf("mixed keyword and field lists are not supported")
		}
		// Keywords are full-text searches: substring semantics.
		ms, err := stringMatchers("contains", "", scalarString(v), false)
		if err != nil {
			return nil, err
		}
		k.matchers = append(k.matchers, ms...)
	}
	return k, nil
}
