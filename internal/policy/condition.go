package policy

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/ext"
)

// RouteFields are what a route's condition may ask about: the request as
// it arrived and where it came from. Nothing tempeh counts or judges
// (reputation, rates, the body, the bot score): those change while a
// client is served, and a client whose behaviour moved it to another
// backend could not be followed.
var RouteFields = map[string][]string{
	"req": {"ip", "method", "scheme", "host", "host_normalized", "path", "path_normalized", "path_decoded",
		"query", "query_decoded", "uri", "proto", "ua", "headers", "header_names", "proxy", "proxy_proof"},
	"client": {"ip", "country", "asn", "as_org", "hosting", "onion"},
	"tls":    {"present", "ja4", "version", "sni", "alpn"},
}

var routeEnv = mustRouteEnv()

func mustRouteEnv() *cel.Env {
	dyn := cel.MapType(cel.StringType, cel.DynType)
	e, err := cel.NewEnv(
		cel.Variable("req", dyn),
		cel.Variable("client", dyn),
		cel.Variable("tls", dyn),
		ext.Strings(),
		ext.Network(),
		ext.Sets(),
		ext.Lists(),
	)
	if err != nil {
		panic(err)
	}
	return e
}

// Condition is a route's when: a CEL expression over RouteFields.
type Condition struct {
	src string
	prg cel.Program
}

// CompileCondition checks and compiles a route's when. It refuses a field
// outside RouteFields, and the variables used whole (req[x], size(req)),
// so what a condition reads is known when it loads.
func CompileCondition(expr string) (*Condition, error) {
	if strings.TrimSpace(expr) == "" {
		return nil, fmt.Errorf("empty when")
	}
	a, iss := routeEnv.Compile(expr)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if a.OutputType() != cel.BoolType && a.OutputType() != cel.DynType {
		return nil, fmt.Errorf("when must be a boolean expression, got %s", a.OutputType())
	}
	if err := checkFields(a.NativeRep().Expr()); err != nil {
		return nil, err
	}
	prg, err := routeEnv.Program(a, cel.CostLimit(costLimit), cel.EvalOptions(cel.OptOptimize))
	if err != nil {
		return nil, err
	}
	return &Condition{src: expr, prg: prg}, nil
}

// checkFields says which field of RouteFields an expression reads that it
// may not, or that it reads a variable whole.
func checkFields(root celast.Expr) error {
	var problem error
	used, named := 0, 0
	field := func(v, f string) {
		named++
		if problem == nil && !slices.Contains(RouteFields[v], f) {
			problem = fmt.Errorf("a route's when cannot read %s.%s; it reads %s", v, f, fieldList())
		}
	}
	celast.PreOrderVisit(root, celast.NewExprVisitor(func(e celast.Expr) {
		switch e.Kind() {
		case celast.IdentKind:
			if _, ok := RouteFields[e.AsIdent()]; ok {
				used++
			}
		case celast.SelectKind:
			s := e.AsSelect()
			if op := s.Operand(); op.Kind() == celast.IdentKind {
				if _, ok := RouteFields[op.AsIdent()]; ok {
					field(op.AsIdent(), s.FieldName())
				}
			}
		case celast.CallKind:
			c := e.AsCall()
			if (c.FunctionName() == operators.Index || c.FunctionName() == operators.OptIndex) && len(c.Args()) == 2 {
				op, key := c.Args()[0], c.Args()[1]
				if op.Kind() == celast.IdentKind && key.Kind() == celast.LiteralKind {
					if _, ok := RouteFields[op.AsIdent()]; ok {
						if s, isStr := key.AsLiteral().(types.String); isStr {
							field(op.AsIdent(), string(s))
						}
					}
				}
			}
		}
	}))
	if problem != nil {
		return problem
	}
	if used != named {
		return fmt.Errorf("a route's when reads fields by name (req.path, client.country), not req, client or tls whole")
	}
	return nil
}

func fieldList() string {
	vars := make([]string, 0, len(RouteFields))
	for v := range RouteFields {
		vars = append(vars, v)
	}
	sort.Strings(vars)
	var out []string
	for _, v := range vars {
		out = append(out, v+".{"+strings.Join(RouteFields[v], ",")+"}")
	}
	return strings.Join(out, " ")
}

// Match evaluates the condition over act (engine.Request.RouteActivation).
func (c *Condition) Match(act map[string]any) (bool, error) {
	out, _, err := c.prg.Eval(act)
	if err != nil {
		return false, hush(err) // engine.ErrCostLimit past its cost limit; else without CEL's message
	}
	b, ok := out.Value().(bool)
	return ok && b, nil
}

// String is the condition as written.
func (c *Condition) String() string { return c.src }
