package sitestyle

import (
	"regexp"
	"slices"
	"strings"
)

// sheet is what tempeh reads of a site's CSS: the custom properties set on
// the root or the body, and the root's, the body's and links' colors and
// fonts, for each color scheme. Later rules win, as in the browser; how
// specific a selector is doesn't count.
type sheet struct {
	vars  [nCtx]map[string]string // "--primary" → its value
	props [nCtx]map[string]string // "body.background", "root.color", "link.color", "body.font"
	// imports are the stylesheets @import names, in order.
	imports []string
	// classes are the classes the page's <html> and <body> carry: a rule
	// for one of them alone is a rule for that element (utility CSS puts
	// a body's colors in classes).
	classes map[string]string // class → "root" or "body"
	// work is what is left of the declarations a read may take in, across
	// all its sheets: a sheet of many selectors each with many
	// declarations must not keep tempeh busy for minutes.
	work int
}

// maxWork bounds the declarations of a read: selectors that match times
// declarations, summed over its sheets.
const maxWork = 200_000

func newSheet() *sheet {
	s := &sheet{classes: map[string]string{}, work: maxWork}
	for i := range nCtx {
		s.vars[i], s.props[i] = map[string]string{}, map[string]string{}
	}
	return s
}

// maxDepth bounds nesting of at-rules tempeh follows.
const maxDepth = 8

var comments = regexp.MustCompile(`(?s)/\*.*?\*/`)

// parse reads a stylesheet into s.
func (s *sheet) parse(css string) {
	s.block(comments.ReplaceAllString(css, " "), ctxBase, 0)
}

func (s *sheet) block(css string, ctx, depth int) {
	for i := 0; i < len(css); {
		j := scan(css, i, "{;}")
		if j >= len(css) {
			return
		}
		prelude := strings.TrimSpace(css[i:j])
		switch css[j] {
		case ';':
			if name, rest := atRule(prelude); name == "import" {
				if u := importURL(rest); u != "" {
					s.imports = append(s.imports, u)
				}
			}
			i = j + 1
			continue
		case '}': // a stray one
			i = j + 1
			continue
		}
		end := closing(css, j)
		body := css[j+1 : end]
		i = end + 1
		if name, rest := atRule(prelude); name != "" {
			if depth >= maxDepth {
				continue
			}
			switch name {
			case "media":
				if c, ok := mediaCtx(rest, ctx); ok {
					s.block(body, c, depth+1)
				}
			case "supports", "layer", "scope", "document":
				s.block(body, ctx, depth+1)
			}
			continue
		}
		s.rule(prelude, body, ctx)
	}
}

// scan is the index of the first of chars in css from i on, outside
// strings and parentheses; len(css) for none.
func scan(css string, i int, chars string) int {
	depth := 0
	var quote byte
	for ; i < len(css); i++ {
		c := css[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case depth == 0 && strings.IndexByte(chars, c) >= 0:
			return i
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth = max(0, depth-1)
		}
	}
	return len(css)
}

// closing is the index of the brace that closes the one at open, or
// len(css) when none does.
func closing(css string, open int) int {
	depth := 0
	for i := open; i < len(css); {
		k := scan(css, i, "{}")
		if k >= len(css) {
			return len(css)
		}
		if css[k] == '{' {
			depth++
		} else if depth--; depth == 0 {
			return k
		}
		i = k + 1
	}
	return len(css)
}

// atRule splits "@media screen" into "media" and "screen"; "" for a rule
// that is no at-rule.
func atRule(prelude string) (name, rest string) {
	if !strings.HasPrefix(prelude, "@") {
		return "", ""
	}
	name, rest, _ = strings.Cut(prelude[1:], " ")
	if i := strings.IndexByte(name, '('); i >= 0 { // @media(prefers-color-scheme:dark)
		name, rest = name[:i], name[i:]+" "+rest
	}
	return strings.ToLower(name), strings.TrimSpace(rest)
}

var importRe = regexp.MustCompile(`^(?:url\(\s*)?["']?([^"')\s]+)["']?\s*\)?`)

func importURL(rest string) string {
	m := importRe.FindStringSubmatch(strings.TrimSpace(rest))
	if m == nil {
		return ""
	}
	// An import for print only is not what a screen shows.
	if after := strings.ToLower(rest[len(m[0]):]); strings.Contains(after, "print") && !strings.Contains(after, "screen") {
		return ""
	}
	return m[1]
}

// mediaCtx is the color scheme the rules under a media query apply in,
// or false for a query that isn't what a screen of any size shows by
// default: print, a width, a pointer, a preference other than the scheme.
func mediaCtx(q string, ctx int) (int, bool) {
	q = strings.ToLower(strings.Join(strings.Fields(q), " "))
	switch {
	case strings.Contains(q, "print") && !strings.Contains(q, "screen"),
		strings.HasPrefix(q, "not "),
		strings.Contains(q, "width"), strings.Contains(q, "height"), strings.Contains(q, "hover"),
		strings.Contains(q, "pointer"), strings.Contains(q, "orientation"), strings.Contains(q, "resolution"),
		strings.Contains(q, "aspect-ratio"), strings.Contains(q, "prefers-contrast"),
		strings.Contains(q, "forced-colors"), strings.Contains(q, "inverted-colors"):
		return 0, false
	case strings.Contains(q, "prefers-color-scheme: dark") || strings.Contains(q, "prefers-color-scheme:dark"):
		return pick(ctx, ctxDark)
	case strings.Contains(q, "prefers-color-scheme: light") || strings.Contains(q, "prefers-color-scheme:light"):
		return pick(ctx, ctxLight)
	}
	return ctx, true
}

// pick is the scheme of a rule for scheme inside a block for ctx: none
// when they disagree.
func pick(ctx, scheme int) (int, bool) {
	if ctx != ctxBase && ctx != scheme {
		return 0, false
	}
	return scheme, true
}

// The class and attribute selectors that name a dark or a light scheme.
var (
	darkMark  = regexp.MustCompile(`\.(?:dark|dark-mode|dark-theme|theme-dark|is-dark|mode-dark)(?:[^\w-]|$)|\[data-(?:theme|bs-theme|mode|color-mode|color-scheme|scheme|appearance)\s*=\s*["']?dark["']?\s*\]`)
	lightMark = regexp.MustCompile(`\.(?:light|light-mode|light-theme|theme-light|is-light|mode-light)(?:[^\w-]|$)|\[data-(?:theme|bs-theme|mode|color-mode|color-scheme|scheme|appearance)\s*=\s*["']?light["']?\s*\]`)
	combin    = regexp.MustCompile(`\s*[>+~]\s*|\s+`)
)

// target says what a selector selects: "root" (html, :root), "body",
// "link" (a, a:link), or "" for anything else; and the scheme it is for.
func (s *sheet) target(sel string, ctx int) (string, int) {
	sel = strings.ToLower(strings.TrimSpace(sel))
	if sel == "" || len(sel) > 200 {
		return "", 0
	}
	if darkMark.MatchString(sel) {
		c, ok := pick(ctx, ctxDark)
		if !ok {
			return "", 0
		}
		ctx, sel = c, darkMark.ReplaceAllStringFunc(sel, keepTail)
	} else if lightMark.MatchString(sel) {
		c, ok := pick(ctx, ctxLight)
		if !ok {
			return "", 0
		}
		ctx, sel = c, lightMark.ReplaceAllStringFunc(sel, keepTail)
	}
	what := "root" // a scheme class alone (.dark) is on the root
	for _, part := range combin.Split(strings.TrimSpace(sel), -1) {
		switch part {
		case "":
		case "html", ":root", "html:root", ":host":
			what = "root"
		case "body":
			what = "body"
		case "a", "a:link", "a:any-link":
			what = "link"
		default:
			el, ok := s.classes[strings.TrimPrefix(part, ".")]
			if !strings.HasPrefix(part, ".") || strings.ContainsAny(part[1:], ".:[\\") || !ok {
				return "", 0
			}
			what = el
		}
	}
	return what, ctx
}

// keepTail keeps the character after a scheme class the match took.
func keepTail(m string) string {
	if strings.HasSuffix(m, "]") {
		return ""
	}
	last := m[len(m)-1]
	if last == ' ' || last == '>' || last == '+' || last == '~' {
		return string(last)
	}
	if strings.ContainsRune("-_abcdefghijklmnopqrstuvwxyz0123456789", rune(last)) {
		return ""
	}
	return string(last)
}

func (s *sheet) rule(prelude, body string, ctx int) {
	if s.work <= 0 {
		return
	}
	type sel struct {
		what string
		ctx  int
	}
	var sels []sel
	for _, p := range splitTop(prelude, ",") {
		// The same element twice ("body, body") is taken once.
		if what, c := s.target(p, ctx); what != "" && !slices.Contains(sels, sel{what, c}) {
			sels = append(sels, sel{what, c})
		}
	}
	if len(sels) == 0 {
		return
	}
	for _, d := range splitTop(body, ";") {
		if s.work -= len(sels); s.work <= 0 {
			return
		}
		if strings.ContainsAny(d, "{}") { // nested rules
			continue
		}
		name, value, ok := strings.Cut(d, ":")
		if !ok {
			continue
		}
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		value = strings.TrimSpace(strings.TrimSuffix(value, "!important"))
		if value == "" || len(value) > 2000 {
			continue
		}
		for _, x := range sels {
			s.declare(x.what, x.ctx, name, value)
		}
	}
}

func (s *sheet) declare(what string, ctx int, name, value string) {
	if strings.HasPrefix(name, "--") {
		if what != "link" && len(s.vars[ctx]) < 5000 {
			s.vars[ctx][name] = value
		}
		return
	}
	switch strings.ToLower(name) {
	case "background-color", "background":
		if what != "link" {
			s.props[ctx][what+".background"] = value
		}
	case "color":
		s.props[ctx][what+".color"] = value
	case "font-family":
		if what != "link" {
			s.props[ctx][what+".font"] = value
		}
	}
}

// resolve replaces var(--x) and var(--x, fallback) in v with what vars
// holds, the fallback where it holds nothing. budget is how many var()s
// it may still look up: variables that fan out to many others, even to
// nothing ("var(--a,)var(--a,)"), cost a lookup each and stop it.
func resolve(v string, vars func(string) (string, bool), budget *int) (string, bool) {
	return resolveIn(v, vars, budget, 0)
}

// maxLookups is the budget of one value's resolve.
const maxLookups = 500

func resolveIn(v string, vars func(string) (string, bool), budget *int, depth int) (string, bool) {
	if depth > 8 || len(v) > maxValue {
		return "", false
	}
	for {
		i := strings.Index(v, "var(")
		if i < 0 {
			return v, true
		}
		if *budget--; *budget < 0 {
			return "", false
		}
		end := scan(v, i+4, ")")
		if end >= len(v) {
			return "", false
		}
		inner := v[i+4 : end]
		name, fallback, hasFB := strings.Cut(inner, ",")
		name = strings.TrimSpace(name)
		val, ok := vars(name)
		if ok {
			val, ok = resolveIn(val, vars, budget, depth+1)
		}
		if !ok {
			if !hasFB {
				return "", false
			}
			if val, ok = resolveIn(strings.TrimSpace(fallback), vars, budget, depth+1); !ok {
				return "", false
			}
		}
		if len(v)-(end+1-i)+len(val) > maxValue {
			return "", false // variables that double at every step
		}
		v = v[:i] + val + v[end+1:]
	}
}

// maxValue bounds a value with its variables put in.
const maxValue = 4000

// resolveValue resolves one value with a budget of its own.
func resolveValue(v string, vars func(string) (string, bool)) (string, bool) {
	budget := maxLookups
	return resolve(v, vars, &budget)
}
