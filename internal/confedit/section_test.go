package confedit

import (
	"errors"
	"strings"
	"testing"
)

func TestSection(t *testing.T) {
	got, ok, err := Section([]byte(conf), "routes")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	want := "routes:\n  # the shop's API\n  - host: api.example.com\n    upstream: http://10.0.0.5:8080\n\n  # the blog\n  - host: blog.example.com\n    upstream: http://10.0.0.6\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	// The comment above a key goes with it; the one at the end of the file
	// heads nothing and stays out.
	if got, _, _ := Section([]byte(conf), "hosts"); got != "# The sites tempeh answers for.\nhosts: [shop.example.com, blog.example.com]  # and nothing else\n" {
		t.Fatalf("hosts: %q", got)
	}
	if got, _, _ := Section([]byte(conf), "pages"); strings.Contains(got, "the end") {
		t.Fatalf("pages took the file's last comment: %q", got)
	}
	if _, ok, err := Section([]byte(conf), "thresholds"); ok || err != nil {
		t.Fatal("a key the file lacks", ok, err)
	}
	// The file's header heads no setting: the first keeps it out, and a
	// restore of the first leaves it.
	if got, _, _ := Section([]byte(conf), "listen"); strings.Contains(got, "# tempeh.yaml") {
		t.Fatalf("listen took the file's header: %q", got)
	}
	if got := edit(t, conf, func(d *Doc) error { return d.SetSection("listen", "listen:\n  http: \":9090\"\n") }); !strings.HasPrefix(got, "# tempeh.yaml\nlisten:\n  http: \":9090\"\n") {
		t.Fatalf("the header went: %q", got)
	}
	keys, err := TopKeys([]byte(conf))
	if err != nil || strings.Join(keys, ",") != "listen,hosts,routes,pages" {
		t.Fatal(keys, err)
	}
}

func TestSetSection(t *testing.T) {
	// What a snapshot held: the routes as they were, comments included.
	old := "routes:\n  # only the shop, then\n  - host: shop.example.com\n    upstream: http://10.0.0.9   # the old box\n"
	got := edit(t, conf, func(d *Doc) error { return d.SetSection("routes", old) })
	want := strings.Replace(conf, "routes:\n  # the shop's API\n  - host: api.example.com\n    upstream: http://10.0.0.5:8080\n\n  # the blog\n  - host: blog.example.com\n    upstream: http://10.0.0.6\n",
		old, 1)
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// Its head comment is replaced with the section's, not kept twice.
	got = edit(t, conf, func(d *Doc) error { return d.SetSection("hosts", "# Only these.\nhosts: [shop.example.com]\n") })
	if strings.Contains(got, "The sites tempeh answers for") || !strings.Contains(got, "# Only these.\nhosts: [shop.example.com]\n") {
		t.Fatalf("hosts:\n%s", got)
	}
	// A key the file lacks comes after the last setting, a blank line
	// before it, the file's last comment after both.
	got = edit(t, conf, func(d *Doc) error {
		return d.SetSection("thresholds", "# stricter\nthresholds:\n  block: 60\n")
	})
	if !strings.Contains(got, "      brand: Blog\n\n# stricter\nthresholds:\n  block: 60\n") {
		t.Fatalf("added:\n%s", got)
	}
	// A file whose settings are indented gets the section at their column.
	ind := "  listen:\n    http: \":8080\"\n  hosts: [a.example.com]\n"
	got = edit(t, ind, func(d *Doc) error { return d.SetSection("hosts", "hosts:\n  - b.example.com\n") })
	if got != "  listen:\n    http: \":8080\"\n  hosts:\n    - b.example.com\n" {
		t.Fatalf("indented: %q", got)
	}
	// CRLF files stay CRLF.
	crlf := strings.ReplaceAll(conf, "\n", "\r\n")
	got = edit(t, crlf, func(d *Doc) error { return d.SetSection("hosts", "hosts: [x.example.com]\n") })
	if strings.Count(got, "\n") != strings.Count(got, "\r\n") || !strings.Contains(got, "hosts: [x.example.com]\r\n") {
		t.Fatalf("crlf: %q", got)
	}
}

func TestSetSectionRefuses(t *testing.T) {
	d, err := Parse([]byte(conf))
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"another key":  "pages:\n  brand: X\n",
		"two keys":     "routes: []\npages: {}\n",
		"not yaml":     "routes: [\n",
		"no key":       "# just a comment\n",
		"a merge key":  "<<: {a: 1}\n",
		"aliases":      "routes: [&a x, *a]\n",
		"not mappings": "- routes\n",
	} {
		before := string(d.Bytes())
		if err := d.SetSection("routes", text); err == nil {
			t.Errorf("%s: taken", name)
		}
		if string(d.Bytes()) != before {
			t.Errorf("%s: the file changed", name)
		}
	}
	// A section must hold nothing but its key: text after it that YAML
	// would read into another key is refused, and so is text that ends a
	// block scalar the line edit cannot place.
	if err := d.SetSection("routes", "routes:\n  - host: a.example.com\nhosts: []\n"); err == nil {
		t.Error("a second key slipped in")
	}
}

func TestApplySection(t *testing.T) {
	w := writer(t, conf)
	res, err := w.Apply(Change{Set: []string{"hosts"}, Text: "hosts: [only.example.com]\n"})
	if err != nil || !res.Changed {
		t.Fatal(res, err)
	}
	if _, err := w.Apply(Change{Set: []string{"pages", "hosts"}, Text: "hosts: []\n"}); err == nil {
		t.Fatal("a section below the top")
	}
	// Expect holds for a section as for a value.
	_, v, _ := w.Get([]string{"routes"}, new(any))
	if _, err := w.Apply(Change{Set: []string{"routes"}, Text: "routes: []\n", Expect: "0000"}); !errors.Is(err, ErrChanged) {
		t.Fatal("a stale Expect", err)
	}
	if _, err := w.Apply(Change{Set: []string{"routes"}, Text: "routes: []\n", Expect: v}); err != nil {
		t.Fatal(err)
	}
}
