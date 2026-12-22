package policy

import (
	celast "cel.dev/cel-go/common/ast"
)

// Deeper reports whether an expression of the rule nests deeper than most.
// Checking its types costs by the cube of that: a list in a list, 200 deep,
// is 400 bytes and takes half a second. One that does not parse is not
// deeper; Compile says what is wrong with it.
func Deeper(s Spec, most int) bool {
	exprs := []string{s.When}
	if s.Rate != nil {
		exprs = append(exprs, s.Rate.By)
	}
	for _, expr := range exprs {
		a, iss := env.Parse(expr)
		if iss.Err() == nil && deeper(celast.NavigateExpr(a.NativeRep(), a.NativeRep().Expr()), most) {
			return true
		}
	}
	return false
}

func deeper(e celast.NavigableExpr, most int) bool {
	if most <= 0 {
		return true
	}
	for _, c := range e.Children() {
		if deeper(c, most-1) {
			return true
		}
	}
	return false
}
