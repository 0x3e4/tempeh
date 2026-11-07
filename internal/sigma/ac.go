package sigma

import "sort"

// automaton is an Aho–Corasick automaton: it finds every one of a set of
// patterns in a text in one pass, in time linear in the text and the
// matches, however many patterns there are.
type automaton struct {
	nodes []acNode
}

type acNode struct {
	edges []acEdge // sorted by byte
	fail  int32
	// out are the patterns that end here, own and through fail links.
	out []int32
}

type acEdge struct {
	b    byte
	next int32
}

func (n *acNode) next(b byte) (int32, bool) {
	e := n.edges
	i := sort.Search(len(e), func(i int) bool { return e[i].b >= b })
	if i < len(e) && e[i].b == b {
		return e[i].next, true
	}
	return 0, false
}

func newAutomaton(patterns []string) *automaton {
	a := &automaton{nodes: []acNode{{}}}
	for id, p := range patterns {
		cur := int32(0)
		for i := 0; i < len(p); i++ {
			nx, ok := a.nodes[cur].next(p[i])
			if !ok {
				nx = int32(len(a.nodes))
				a.nodes = append(a.nodes, acNode{})
				n := &a.nodes[cur]
				j := sort.Search(len(n.edges), func(j int) bool { return n.edges[j].b >= p[i] })
				n.edges = append(n.edges, acEdge{})
				copy(n.edges[j+1:], n.edges[j:])
				n.edges[j] = acEdge{p[i], nx}
			}
			cur = nx
		}
		a.nodes[cur].out = append(a.nodes[cur].out, int32(id))
	}
	// Breadth first: a node's fail link is the longest proper suffix of
	// its path that is a path too.
	queue := make([]int32, 0, len(a.nodes))
	for _, e := range a.nodes[0].edges {
		queue = append(queue, e.next) // depth 1 fails to the root
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for _, e := range a.nodes[u].edges {
			v := e.next
			f := a.nodes[u].fail
			for {
				if nx, ok := a.nodes[f].next(e.b); ok && nx != v {
					a.nodes[v].fail = nx
					break
				}
				if f == 0 {
					a.nodes[v].fail = 0
					break
				}
				f = a.nodes[f].fail
			}
			a.nodes[v].out = append(a.nodes[v].out, a.nodes[a.nodes[v].fail].out...)
			queue = append(queue, v)
		}
	}
	return a
}

// find calls hit for each pattern that occurs in s (once per occurrence).
func (a *automaton) find(s string, hit func(pattern int)) {
	cur := int32(0)
	for i := 0; i < len(s); i++ {
		for {
			if nx, ok := a.nodes[cur].next(s[i]); ok {
				cur = nx
				break
			}
			if cur == 0 {
				break
			}
			cur = a.nodes[cur].fail
		}
		for _, p := range a.nodes[cur].out {
			hit(int(p))
		}
	}
}
