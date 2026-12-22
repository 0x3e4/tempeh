package policy

import (
	"errors"
	"fmt"
	"strings"

	"cel.dev/cel-go/cel"

	"github.com/0x3e4/tempeh/internal/engine"
)

// exception is the condition of a rule exception (rule_exceptions): CEL
// over the request, as a rule's when, with the same variables and cost
// limit.
type exception struct {
	prg    cel.Program
	inputs inputs
}

// ReadsBodyValues as a rule's.
func (e *exception) ReadsBodyValues() bool { return e.inputs.body }

func (e *exception) Holds(req *engine.Request) (bool, error) {
	out, _, err := e.prg.Eval(e.inputs.vars(req))
	if err != nil {
		return false, hush(err)
	}
	b, ok := out.Value().(bool)
	return ok && b, nil
}

// CompileException compiles an exception's condition. readsResp says
// whether it reads the response: only a rule of the response phase may
// have such an exception, since a request-phase rule is done before there
// is one.
func CompileException(when string) (cond engine.Cond, readsResp bool, err error) {
	if strings.TrimSpace(when) == "" {
		return nil, false, errors.New("empty 'when'")
	}
	ast, iss := env.Compile(when)
	if iss.Err() != nil {
		return nil, false, iss.Err()
	}
	if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
		return nil, false, fmt.Errorf("'when' must be a boolean expression, got %s", ast.OutputType())
	}
	prg, err := env.Program(ast, cel.CostLimit(costLimit), cel.EvalOptions(cel.OptOptimize))
	if err != nil {
		return nil, false, err
	}
	paths := readPaths(ast.NativeRep().Expr())
	for _, p := range paths {
		if root, _, _ := strings.Cut(strings.SplitN(p.name, "[", 2)[0], "."); root == "resp" { // resp.status, resp["status"]
			readsResp = true
		}
	}
	return &exception{prg: prg, inputs: inputsOf(paths)}, readsResp, nil
}
