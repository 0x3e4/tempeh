package sigma

import (
	"github.com/0x3e4/tempeh/internal/engine"
)

// Reads is what the rule's detection reads of req: each field it names, as
// it names it (cs-uri-query), with the request's value there, in the order
// the detection names them, once each.
func (r *rule) Reads(req *engine.Request) []engine.Read {
	var out []engine.Read
	seen := map[string]bool{}
	read := func(c *fieldCond) {
		if c.name == "" || seen[c.name] || c.get == nil {
			return
		}
		seen[c.name] = true
		vals, known := c.get(req)
		switch {
		case !known:
			out = append(out, engine.Read{Name: c.name, Value: "not known yet (the response)"})
		case len(vals.Raw) == 1:
			out = append(out, engine.Read{Name: c.name, Value: engine.ShowValue(vals.Raw[0])})
		case len(vals.Raw) == 0:
			out = append(out, engine.Read{Name: c.name, Value: engine.ShowValue(nil)})
		default:
			out = append(out, engine.Read{Name: c.name, Value: engine.ShowValue(vals.Raw)})
		}
	}
	var sel func(s selection)
	sel = func(s selection) {
		switch s := s.(type) {
		case mapSelection:
			for _, c := range s {
				read(c)
			}
		case anySelection:
			for _, x := range s {
				sel(x)
			}
		}
	}
	var walk func(n node)
	walk = func(n node) {
		switch n := n.(type) {
		case *leaf:
			sel(n.sel)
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
	walk(r.cond)
	return out
}
