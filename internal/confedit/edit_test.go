package confedit

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A config as people write it: comments above and beside settings, blank
// lines between sections, flow and block lists.
const conf = `# tempeh.yaml
listen:
  http: ":8080"   # behind the load balancer

# The sites tempeh answers for.
hosts: [shop.example.com, blog.example.com]  # and nothing else

routes:
  # the shop's API
  - host: api.example.com
    upstream: http://10.0.0.5:8080

  # the blog
  - host: blog.example.com
    upstream: http://10.0.0.6

pages:
  hosts:
    shop.example.com:
      brand: Shop
    blog.example.com:
      brand: Blog

# the end
`

func edit(t *testing.T, src string, f func(d *Doc) error) string {
	t.Helper()
	d, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if err := f(d); err != nil {
		t.Fatal(err)
	}
	return string(d.Bytes())
}

func TestEdits(t *testing.T) {
	for _, c := range []struct {
		name string
		do   func(d *Doc) error
		want string
	}{
		{"a flow list stays one line, its comment with it", func(d *Doc) error {
			return d.Append([]string{"hosts"}, "www.example.com")
		}, strings.Replace(conf, "hosts: [shop.example.com, blog.example.com]  # and nothing else",
			"hosts: [shop.example.com, blog.example.com, www.example.com]  # and nothing else", 1)},
		{"a flow list loses an item", func(d *Doc) error {
			_, err := d.Remove([]string{"hosts"}, func(n *yaml.Node) bool { return n.Value == "shop.example.com" })
			return err
		}, strings.Replace(conf, "hosts: [shop.example.com, blog.example.com]", "hosts: [blog.example.com]", 1)},
		{"a block list gains an item after the last", func(d *Doc) error {
			return d.Append([]string{"routes"}, map[string]any{"host": "www.example.com", "upstream": "http://10.0.0.7"})
		}, strings.Replace(conf, "    upstream: http://10.0.0.6\n", "    upstream: http://10.0.0.6\n  - host: www.example.com\n    upstream: http://10.0.0.7\n", 1)},
		{"a block list loses an item with its comment", func(d *Doc) error {
			_, err := d.Remove([]string{"routes"}, func(n *yaml.Node) bool {
				var r struct{ Host string }
				n.Decode(&r)
				return r.Host == "api.example.com"
			})
			return err
		}, strings.Replace(conf, "  # the shop's API\n  - host: api.example.com\n    upstream: http://10.0.0.5:8080\n\n", "", 1)},
		{"a nested key changes, its siblings stay", func(d *Doc) error {
			return d.Set([]string{"pages", "hosts", "blog.example.com"}, map[string]any{"brand": "The Blog", "accent": "#336699"})
		}, strings.Replace(conf, "    blog.example.com:\n      brand: Blog\n", "    blog.example.com:\n      accent: '#336699'\n      brand: The Blog\n", 1)},
		{"a nested key is added at the end of its mapping", func(d *Doc) error {
			return d.Set([]string{"pages", "hosts", "www.example.com"}, map[string]any{"brand": "WWW"})
		}, strings.Replace(conf, "      brand: Blog\n", "      brand: Blog\n    www.example.com:\n      brand: WWW\n", 1)},
		{"a nested key goes, with the mapping it leaves", func(d *Doc) error {
			return d.Delete([]string{"pages", "hosts", "shop.example.com"})
		}, strings.Replace(conf, "    shop.example.com:\n      brand: Shop\n", "", 1)},
		{"a scalar keeps the comment on its line", func(d *Doc) error {
			return d.Set([]string{"listen", "http"}, ":9090")
		}, strings.Replace(conf, `  http: ":8080"   # behind`, `  http: :9090  # behind`, 1)},
		{"a new top-level key comes after the last, before the closing comment", func(d *Doc) error {
			return d.Set([]string{"rule_modes"}, map[string]string{"sqlmap": "shadow"})
		}, strings.Replace(conf, "      brand: Blog\n", "      brand: Blog\n\nrule_modes:\n  sqlmap: shadow\n", 1)},
		{"missing mappings on the way are made", func(d *Doc) error {
			return d.Set([]string{"bots", "categories", "ai_crawler"}, "challenge")
		}, strings.Replace(conf, "      brand: Blog\n", "      brand: Blog\n\nbots:\n  categories:\n    ai_crawler: challenge\n", 1)},
		{"a key and the comment lines above it go", func(d *Doc) error {
			return d.Delete([]string{"hosts"})
		}, strings.Replace(conf, "# The sites tempeh answers for.\nhosts: [shop.example.com, blog.example.com]  # and nothing else\n\n", "", 1)},
	} {
		got := edit(t, conf, c.do)
		if got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, got, c.want)
		}
	}
}

func TestEditsOfEmptyAndOdd(t *testing.T) {
	for _, c := range []struct {
		name, src string
		do        func(d *Doc) error
		want      string
	}{
		{"an empty file", "", func(d *Doc) error { return d.Append([]string{"hosts"}, "a.example") },
			"hosts:\n  - a.example\n"},
		{"only comments", "# nothing yet\n", func(d *Doc) error { return d.Set([]string{"hosts"}, []string{"a.example"}) },
			"# nothing yet\n\nhosts:\n  - a.example\n"},
		{"a key with nothing", "hosts:\nlisten: {http: ':8080'}\n", func(d *Doc) error { return d.Append([]string{"hosts"}, "a.example") },
			"hosts:\n  - a.example\nlisten: {http: ':8080'}\n"},
		{"an empty mapping on the way", "pages:\n", func(d *Doc) error {
			return d.Set([]string{"pages", "hosts", "a.example"}, map[string]string{"brand": "A"})
		},
			"pages:\n  hosts:\n    a.example:\n      brand: A\n"},
		{"a flow mapping on the way", "bots: {ranges: {refresh: 6h}}\n", func(d *Doc) error {
			return d.Set([]string{"bots", "categories", "ai_crawler"}, "block")
		}, "bots:\n  categories:\n    ai_crawler: block\n  ranges:\n    refresh: 6h\n"},
		{"the last item of a block list", "hosts:\n  - a.example\n", func(d *Doc) error {
			_, err := d.Remove([]string{"hosts"}, func(n *yaml.Node) bool { return true })
			return err
		}, "hosts: []\n"},
		{"the last item of a nested list with a key after it", "waiting_room:\n  rooms:\n    - name: x\n      paths:\n        - /x\n  events: []\nz: 1\n", func(d *Doc) error {
			_, err := d.Remove([]string{"waiting_room", "rooms"}, func(n *yaml.Node) bool { return true })
			return err
		}, "waiting_room:\n  rooms: []\n  events: []\nz: 1\n"},
		{"CRLF line ends stay", "listen:\r\n  http: ':8080'\r\nhosts: [a.example]\r\n", func(d *Doc) error { return d.Append([]string{"hosts"}, "b.example") },
			"listen:\r\n  http: ':8080'\r\nhosts: [a.example, b.example]\r\n"},
		{"a long flow list becomes a block", "hosts: [a.example]\n", func(d *Doc) error {
			return d.Set([]string{"hosts"}, []string{strings.Repeat("a", 60) + ".example", strings.Repeat("b", 60) + ".example"})
		}, "hosts:\n  - " + strings.Repeat("a", 60) + ".example\n  - " + strings.Repeat("b", 60) + ".example\n"},
		{"a value needing quotes", "x: 1\n", func(d *Doc) error { return d.Set([]string{"note"}, "yes: no #") },
			"x: 1\n\nnote: 'yes: no #'\n"},
		{"a key needing quotes", "x: 1\n", func(d *Doc) error { return d.Set([]string{"y"}, 1) },
			"x: 1\n\n\"y\": 1\n"},
		{"a multi-line value", "x: 1\n", func(d *Doc) error { return d.Set([]string{"x"}, "a\nb") },
			"x: |-\n  a\n  b\n"},
		{"a quoted key keeps its quotes", "\"shop.example.com\": 1\n", func(d *Doc) error { return d.Set([]string{"shop.example.com"}, 2) },
			"\"shop.example.com\": 2\n"},
		{"a block scalar is replaced whole", "a: |\n  one\n  two\nb: 2\n", func(d *Doc) error { return d.Set([]string{"a"}, "x") },
			"a: x\nb: 2\n"},
		{"a dash at the key's column", "routes:\n- host: a.example\n  upstream: http://a\nx: 1\n", func(d *Doc) error {
			return d.Append([]string{"routes"}, map[string]string{"host": "b.example", "upstream": "http://b"})
		}, "routes:\n- host: a.example\n  upstream: http://a\n- host: b.example\n  upstream: http://b\nx: 1\n"},
	} {
		got := edit(t, c.src, c.do)
		if got != c.want {
			t.Errorf("%s:\n%q\nwant:\n%q", c.name, got, c.want)
		}
	}
}

func TestEditErrors(t *testing.T) {
	for _, c := range []struct {
		name, src string
		do        func(d *Doc) error
	}{
		{"not a mapping on the way", "pages: 3\n", func(d *Doc) error { return d.Set([]string{"pages", "hosts"}, 1) }},
		{"not a list", "hosts: a.example\n", func(d *Doc) error { return d.Append([]string{"hosts"}, "b") }},
	} {
		d, err := Parse([]byte(c.src))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.do(d); err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}
	for _, src := range []string{"- a\n- b\n", "{a: 1}\n", "a: [\n"} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("Parse(%q): no error", src)
		}
	}
}

// FuzzEdit: whatever the file, an edit that works leaves a file that
// parses, holds the value at its path, and changes no other top-level
// setting.
func FuzzEdit(f *testing.F) {
	for _, s := range []string{conf, "", "a: 1\n", "hosts:\n  - x\n# c\n\nb: [1, 2]\n", "a:\n  b:\n    c: 1\n  d: 2\n", "x: |\n  t\n\ny: 2\n"} {
		f.Add(s, "hosts", "pages", "v")
	}
	f.Fuzz(func(t *testing.T, src, k1, k2, val string) {
		if len(src) > 4096 || k1 == "" || k2 == "" || strings.ContainsAny(k1+k2, "\r") {
			return
		}
		// Files end with a line break (Bytes writes one): without it, a block
		// scalar last in the file would gain one when something follows it.
		if src != "" && !strings.HasSuffix(src, "\n") {
			src += "\n"
		}
		ops := []func(d *Doc) ([]string, error){
			func(d *Doc) ([]string, error) { return []string{k1}, d.Set([]string{k1}, val) },
			func(d *Doc) ([]string, error) {
				return []string{k1, k2}, d.Set([]string{k1, k2}, map[string]any{"a": val})
			},
			func(d *Doc) ([]string, error) { return []string{k1}, d.Append([]string{k1}, val) },
			func(d *Doc) ([]string, error) { return []string{k1}, d.Delete([]string{k1}) },
		}
		for i, op := range ops {
			d, err := Parse([]byte(src))
			if err != nil {
				return
			}
			before := map[string]any{}
			yaml.Unmarshal([]byte(src), &before)
			path, err := op(d)
			if err != nil {
				continue // refused: fine, as long as it does not break anything
			}
			after := map[string]any{}
			if err := yaml.Unmarshal(d.Bytes(), &after); err != nil {
				t.Fatalf("op %d on %q: the result does not parse: %v\n%s", i, src, err, d.Bytes())
			}
			for k, v := range before {
				if k == path[0] {
					continue
				}
				if !equalYAML(after[k], v) {
					t.Fatalf("op %d on %q changed %s: %v -> %v\n%s", i, src, k, v, after[k], d.Bytes())
				}
			}
			switch i {
			case 0:
				if !d.Equal(path, val) {
					t.Fatalf("op 0 on %q: %s is not %q\n%s", src, k1, val, d.Bytes())
				}
			case 3:
				if _, ok := after[k1]; ok {
					t.Fatalf("op 3 on %q: %s is still there\n%s", src, k1, d.Bytes())
				}
			}
		}
	})
}

func equalYAML(a, b any) bool {
	x, _ := yaml.Marshal(a)
	y, _ := yaml.Marshal(b)
	return string(x) == string(y)
}

// The edits tempeh makes, on the config it ships: each is precise, and
// every line it does not touch stays as it was.
func TestShippedConfig(t *testing.T) {
	src, err := os.ReadFile("../../deploy/tempeh.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		do   func(d *Doc) error
	}{
		{"add a host", func(d *Doc) error { return d.Append([]string{"hosts"}, "shop.example.com") }},
		{"add a route", func(d *Doc) error {
			return d.Set([]string{"routes", "api.example.com"}, map[string]any{"upstream": "http://10.0.0.5:8080"})
		}},
		{"a bot category rule", func(d *Doc) error { return d.Set([]string{"bots", "categories", "ai_crawler"}, "challenge") }},
		{"a rule mode", func(d *Doc) error { return d.Set([]string{"rule_modes", "sqlmap-scanner"}, "shadow") }},
		{"a host's pages", func(d *Doc) error {
			return d.Set([]string{"pages", "hosts", "shop.example.com"}, map[string]any{"brand": "Shop"})
		}},
	} {
		d, err := Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.do(d); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		// Only lines added or changed: every old line but the one edited is
		// still there, in order.
		old, now := strings.Split(string(src), "\n"), strings.Split(string(d.Bytes()), "\n")
		j := lcs(old, now)
		if lost := len(old) - j; lost > 1 {
			t.Errorf("%s: %d lines of the shipped config changed or went", c.name, lost)
		}
	}
}

// lcs is the length of the longest common subsequence of two lists of lines.
func lcs(a, b []string) int {
	prev, cur := make([]int, len(b)+1), make([]int, len(b)+1)
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			switch {
			case a[i-1] == b[j-1]:
				cur[j] = prev[j-1] + 1
			case prev[j] >= cur[j-1]:
				cur[j] = prev[j]
			default:
				cur[j] = cur[j-1]
			}
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
