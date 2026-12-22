package policy

import (
	"fmt"
	"strconv"
	"strings"

	celast "cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"

	"github.com/0x3e4/tempeh/internal/engine"
)

// A path is a value a condition reads: a variable (client), then fields
// (client.asn) and constant indexes (request.headers["user-agent"]), each
// segment a string (a field or a key) or an int64 (a list's index).
type path struct {
	name string
	segs []any
}

// roots are the variables a condition can start a path at.
var roots = func() map[string]bool {
	m := map[string]bool{}
	for k := range (&engine.Request{}).Activation() {
		m[k] = true
	}
	return m
}()

// readPaths are the longest paths e reads, in the order they first appear,
// once each: client.asn, not client as well. A comprehension's own
// variables (u in mcp.resources.exists(u, ...)) are no paths; what it runs
// over is.
func readPaths(e celast.Expr) []path {
	var out []path
	seen := map[string]bool{}
	var walk func(e celast.Expr)
	walk = func(e celast.Expr) {
		if e == nil {
			return
		}
		if p, ok := pathOf(e); ok {
			if !seen[p.name] {
				seen[p.name] = true
				out = append(out, p)
			}
			return
		}
		switch e.Kind() {
		case celast.SelectKind:
			walk(e.AsSelect().Operand())
		case celast.CallKind:
			c := e.AsCall()
			if c.IsMemberFunction() {
				walk(c.Target())
			}
			for _, a := range c.Args() {
				walk(a)
			}
		case celast.ListKind:
			for _, x := range e.AsList().Elements() {
				walk(x)
			}
		case celast.MapKind:
			for _, en := range e.AsMap().Entries() {
				walk(en.AsMapEntry().Key())
				walk(en.AsMapEntry().Value())
			}
		case celast.ComprehensionKind:
			c := e.AsComprehension()
			walk(c.IterRange())
			walk(c.AccuInit())
			walk(c.LoopCondition())
			walk(c.LoopStep())
			walk(c.Result())
		}
	}
	walk(e)
	return out
}

// pathOf is e as a path, if it is one.
func pathOf(e celast.Expr) (path, bool) {
	switch e.Kind() {
	case celast.IdentKind:
		// .body is the variable body named past a comprehension's own
		// variable of that name ([0].exists(body, .body.text ...)): the
		// checker keeps the leading dot then.
		if n := strings.TrimPrefix(e.AsIdent(), "."); roots[n] {
			return path{name: n}, true
		}
	case celast.SelectKind:
		s := e.AsSelect()
		if p, ok := pathOf(s.Operand()); ok {
			return path{name: p.name + "." + s.FieldName(), segs: append(append([]any{}, p.segs...), s.FieldName())}, true
		}
	case celast.CallKind:
		c := e.AsCall()
		if c.FunctionName() != "_[_]" || len(c.Args()) != 2 || c.Args()[1].Kind() != celast.LiteralKind {
			break
		}
		p, ok := pathOf(c.Args()[0])
		if !ok {
			break
		}
		switch k := c.Args()[1].AsLiteral().(type) {
		case types.String:
			return path{name: p.name + "[" + strconv.Quote(string(k)) + "]", segs: append(append([]any{}, p.segs...), string(k))}, true
		case types.Int:
			return path{name: p.name + "[" + strconv.FormatInt(int64(k), 10) + "]", segs: append(append([]any{}, p.segs...), int64(k))}, true
		}
	}
	return path{}, false
}

// value is what p holds in the variables a rule sees (vars), and whether
// it is there.
func (p path) value(vars map[string]any) (any, bool) {
	root, _, _ := strings.Cut(p.name, ".")
	root, _, _ = strings.Cut(root, "[")
	v, ok := vars[root]
	for _, s := range p.segs {
		if !ok {
			return nil, false
		}
		switch k := s.(type) {
		case string:
			switch m := v.(type) {
			case map[string]any:
				v, ok = m[k]
			case map[string]string:
				v, ok = m[k]
			default:
				return nil, false
			}
		case int64:
			switch l := v.(type) {
			case []any:
				ok = k >= 0 && int(k) < len(l)
				if ok {
					v = l[k]
				}
			case []string:
				ok = k >= 0 && int(k) < len(l)
				if ok {
					v = l[k]
				}
			default:
				return nil, false
			}
		}
	}
	return v, ok
}

// Reads is what the condition reads of req: each path with its value, or
// none where the request has nothing there.
func (r *rule) Reads(req *engine.Request) []engine.Read {
	if len(r.paths) == 0 {
		return nil
	}
	vars := r.inputs.vars(req)
	out := make([]engine.Read, 0, len(r.paths))
	for _, p := range r.paths {
		v, ok := p.value(vars)
		if !ok {
			v = nil
		}
		out = append(out, engine.Read{Name: p.name, Value: engine.ShowValue(v)})
	}
	return out
}

// kindOf names the kind of value v is, as a comparison sees it: "" for one
// that says nothing (none, or not known).
func kindOf(v any) string {
	switch v.(type) {
	case bool:
		return "a bool"
	case string:
		return "a string"
	case int, int64, uint32, uint64, float64:
		return "a number"
	case []string, []any:
		return "a list"
	case map[string]any, map[string]string:
		return "a map"
	}
	return ""
}

func literalKind(v any) string {
	switch v.(type) {
	case types.Bool:
		return "a bool"
	case types.String:
		return "a string"
	case types.Int, types.Uint, types.Double:
		return "a number"
	}
	return ""
}

// the is "the string" for "a string": a constant named as itself.
func the(kind string) string { return "the" + strings.TrimPrefix(kind, "a") }

// mismatches are the comparisons in e of a value with a constant of
// another kind: mcp.endpoint (a bool) != "" is always true, client.asn ==
// "396982" never. CEL takes them, since the variables are dynamic; they are
// almost always a mistake. Kinds are those of a request with nothing in
// it, so a path that only exists on some requests (a header) is not judged.
func mismatches(e celast.Expr) []string {
	zero := (&engine.Request{}).Activation()
	var out []string
	var walk func(e celast.Expr)
	walk = func(e celast.Expr) {
		if e == nil {
			return
		}
		switch e.Kind() {
		case celast.CallKind:
			c := e.AsCall()
			if fn := c.FunctionName(); (fn == "_==_" || fn == "_!=_") && len(c.Args()) == 2 {
				a, b := c.Args()[0], c.Args()[1]
				if b.Kind() != celast.LiteralKind {
					a, b = b, a
				}
				if p, ok := pathOf(a); ok && b.Kind() == celast.LiteralKind {
					v, there := p.value(zero)
					pk, lk := kindOf(v), literalKind(b.AsLiteral())
					if there && pk != "" && lk != "" && pk != lk {
						always := "never true, and the condition with it"
						if fn == "_!=_" {
							always = "always true, and only the rest decides"
						}
						lit := fmt.Sprint(b.AsLiteral())
						if s, ok := b.AsLiteral().(types.String); ok {
							lit = strconv.Quote(string(s))
						}
						out = append(out, fmt.Sprintf("compares %s (%s) with %s %s, so that part is %s", p.name, pk, the(lk), lit, always))
					}
				}
			}
			if c.IsMemberFunction() {
				walk(c.Target())
			}
			for _, x := range c.Args() {
				walk(x)
			}
		case celast.SelectKind:
			walk(e.AsSelect().Operand())
		case celast.ListKind:
			for _, x := range e.AsList().Elements() {
				walk(x)
			}
		case celast.MapKind:
			for _, en := range e.AsMap().Entries() {
				walk(en.AsMapEntry().Key())
				walk(en.AsMapEntry().Value())
			}
		case celast.ComprehensionKind:
			c := e.AsComprehension()
			walk(c.IterRange())
			walk(c.AccuInit())
			walk(c.LoopCondition())
			walk(c.LoopStep())
			walk(c.Result())
		}
	}
	walk(e)
	return out
}

// TypeWarnings names the rules that compare a value with a constant of
// another kind (mismatches), for the log at load and the status page.
func TypeWarnings(rules []engine.Rule) []string {
	var out []string
	for _, er := range rules {
		r, ok := er.(*rule)
		if !ok {
			continue
		}
		for _, m := range r.mismatch {
			out = append(out, fmt.Sprintf("%s (%s): %s", r.meta.ID, r.meta.File, m))
		}
	}
	return out
}

// Warnings are what TypeWarnings says of one rule, for the rule tester.
func Warnings(er engine.Rule) []string {
	if r, ok := er.(*rule); ok {
		return r.mismatch
	}
	return nil
}

// HistoryWarnings is Warnings, for a test against recorded requests:
// none of them kept its body's text, and its values were looked at only
// while a rule asked.
func HistoryWarnings(er engine.Rule) []string {
	ws := Warnings(er)
	if r, ok := er.(*rule); ok && r.readsBody {
		ws = append(append([]string{}, ws...), "reads body.text, which no recorded request keeps: it is empty in each of them, so paste a request with its body to test that part")
	}
	if r, ok := er.(*rule); ok && r.ReadsBodyValues() {
		ws = append(append([]string{}, ws...), "reads body.sqli or body.xss, which a recorded request has only if a rule in use read them when it came")
	}
	return ws
}
