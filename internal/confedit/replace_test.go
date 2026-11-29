package confedit

import (
	"errors"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// named matches a list item that is a mapping with name: n.
func named(n string) func(*yaml.Node) bool {
	return func(item *yaml.Node) bool {
		if item.Kind != yaml.MappingNode {
			return false
		}
		for i := 0; i+1 < len(item.Content); i += 2 {
			if item.Content[i].Value == "name" {
				return item.Content[i+1].Value == n
			}
		}
		return false
	}
}

const endpoints = `# MCP servers
mcp:
  endpoints:
    # the public one
    - name: docs
      host: mcp.example.com   # behind the CDN
      path: /mcp
    # internal
    - name: ops
      host: ops.example.com
      path: /mcp

hosts: [a.example]
`

// Replace writes the one item where it stands: the items around it, the
// comment above it and the rest of the file stay as they were.
func TestReplace(t *testing.T) {
	w := writer(t, endpoints)
	item := map[string]any{"name": "docs", "host": "mcp.example.com", "path": "/mcp", "mode": "shadow"}
	res, err := w.Apply(Change{Replace: []string{"mcp", "endpoints"}, Match: named("docs"), Item: item})
	if err != nil || !res.Changed {
		t.Fatalf("replace: %+v %v", res, err)
	}
	got, _ := os.ReadFile(w.Path)
	want := strings.Replace(endpoints, "    - name: docs\n      host: mcp.example.com   # behind the CDN\n      path: /mcp\n",
		"    - host: mcp.example.com\n      mode: shadow\n      name: docs\n      path: /mcp\n", 1)
	if string(got) != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if res.Versions[0] == "" || res.Versions[0] == "absent" {
		t.Fatalf("no version of the list: %q", res.Versions[0])
	}

	// The last item, before the blank line and the next setting.
	if _, err := w.Apply(Change{Replace: []string{"mcp", "endpoints"}, Match: named("ops"),
		Item: map[string]any{"name": "ops", "host": "ops.example.com", "path": "/rpc"}}); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(w.Path)
	if !strings.Contains(string(got), "    # internal\n    - host: ops.example.com\n      name: ops\n      path: /rpc\n\nhosts: [a.example]\n") {
		t.Fatalf("the last item:\n%s", got)
	}
}

// A flow list is written again as one; no item, two items, or no list at
// all change nothing.
func TestReplaceOdd(t *testing.T) {
	w := writer(t, "hosts: [a.example, b.example]\n")
	if _, err := w.Apply(Change{Replace: []string{"hosts"}, Match: func(n *yaml.Node) bool { return n.Value == "b.example" }, Item: "c.example"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(w.Path); string(got) != "hosts: [a.example, c.example]\n" {
		t.Fatalf("flow list: %s", got)
	}

	w = writer(t, strings.Replace(endpoints, "name: ops", "name: docs", 1))
	before, _ := os.ReadFile(w.Path)
	for _, tc := range []struct {
		path  []string
		match string
		want  error
	}{
		{[]string{"mcp", "endpoints"}, "docs", ErrItems},
		{[]string{"mcp", "endpoints"}, "nope", ErrNoItem},
		{[]string{"mcp", "servers"}, "docs", ErrNoItem},
		{[]string{"hosts"}, "docs", ErrNoItem},
	} {
		_, err := w.Apply(Change{Replace: tc.path, Match: named(tc.match), Item: map[string]any{"name": "x"}})
		if !errors.Is(err, tc.want) {
			t.Errorf("%v %s: %v, want %v", tc.path, tc.match, err, tc.want)
		}
	}
	if got, _ := os.ReadFile(w.Path); string(got) != string(before) {
		t.Fatalf("the file changed:\n%s", got)
	}
	if _, err := w.Apply(Change{Replace: []string{"hosts"}, Item: "x"}); err == nil {
		t.Fatal("a Replace without Match went through")
	}
}

// Replace and Remove take an Expect for the whole list: an item someone
// changed meanwhile, anywhere in it, refuses the change. Append takes none.
func TestReplaceExpect(t *testing.T) {
	w := writer(t, endpoints)
	var list []any
	_, ver, err := w.Get([]string{"mcp", "endpoints"}, &list)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.Path, []byte(strings.Replace(endpoints, "ops.example.com", "ops2.example.com", 1)), 0o640); err != nil {
		t.Fatal(err)
	}
	item := map[string]any{"name": "docs", "host": "mcp.example.com", "path": "/mcp", "rate": 60}
	if _, err := w.Apply(Change{Replace: []string{"mcp", "endpoints"}, Match: named("docs"), Item: item, Expect: ver}); !errors.Is(err, ErrChanged) {
		t.Fatalf("a stale replace: %v", err)
	}
	if _, err := w.Apply(Change{Remove: []string{"mcp", "endpoints"}, Match: named("docs"), Expect: ver}); !errors.Is(err, ErrChanged) {
		t.Fatalf("a stale remove: %v", err)
	}
	_, ver, _ = w.Get([]string{"mcp", "endpoints"}, &list)
	res, err := w.Apply(Change{Replace: []string{"mcp", "endpoints"}, Match: named("docs"), Item: item, Expect: ver})
	if err != nil {
		t.Fatalf("a replace on what was read: %v", err)
	}
	if _, err := w.Apply(Change{Remove: []string{"mcp", "endpoints"}, Match: named("ops"), Expect: res.Versions[0]}); err != nil {
		t.Fatalf("a remove on the version the replace gave: %v", err)
	}
	if _, err := w.Apply(Change{Append: []string{"mcp", "endpoints"}, Item: item, Expect: "absent"}); err == nil {
		t.Fatal("an Expect on an Append went through")
	}
}
