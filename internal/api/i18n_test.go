package api

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

var (
	squashSpace = regexp.MustCompile(`\s+`)
	hasLetter   = regexp.MustCompile(`[A-Za-z]`)
	trCall      = regexp.MustCompile(`\btrn?\(\s*"((?:[^"\\]|\\.)*)"`)
	trvCall     = regexp.MustCompile(`\btrv\(\s*"(\w+)",\s*"(\w*)"\s*\)`)
	goEn        = regexp.MustCompile(`\ben\("((?:[^"\\]|\\.)*)"\)`)
	tmplTr      = regexp.MustCompile(`\.L\.(?:Tr|HTML) "((?:[^"\\]|\\.)*)"`)
)

// staticKeys are the texts i18n.js translates in a page: its text nodes and
// title, aria-label, placeholder and alt, whitespace collapsed, outside
// script, style, code, kbd, samp, svg, textarea and noscript and what says
// translate="no"; those with a letter in them.
func staticKeys(t *testing.T, page []byte) []string {
	t.Helper()
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	add := func(s string) {
		if k := strings.TrimSpace(squashSpace.ReplaceAllString(s, " ")); hasLetter.MatchString(k) {
			seen[k] = true
		}
	}
	skip := map[string]bool{"script": true, "style": true, "code": true, "kbd": true, "samp": true, "svg": true, "textarea": true, "noscript": true}
	var walk func(n *html.Node, inHead bool)
	walk = func(n *html.Node, inHead bool) {
		switch n.Type {
		case html.TextNode:
			if !inHead {
				add(n.Data)
			}
			return
		case html.ElementNode:
			if skip[n.Data] {
				return
			}
			if n.Data == "title" && n.FirstChild != nil {
				add(n.FirstChild.Data)
				return
			}
			if n.Data == "head" {
				inHead = true
			}
			for _, a := range n.Attr {
				if a.Key == "translate" && a.Val == "no" {
					return
				}
			}
			if !inHead {
				for _, a := range n.Attr {
					switch a.Key {
					case "title", "aria-label", "placeholder", "alt":
						add(a.Val)
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, inHead)
		}
	}
	walk(doc, false)
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Every text the dashboard shows has its German: the static text of its
// page, each tr("...") of its scripts, and the texts of the pages served
// here (sign-in, consent). A key German leaves as English
// (a name, a unit) is in the dictionary as itself.
func TestGermanComplete(t *testing.T) {
	dict := germanText // read at start: a de.js that does not parse stops the package's tests there
	var missing []string
	need := func(k string) {
		if _, ok := dict[k]; !ok {
			missing = append(missing, k)
		}
	}
	page, err := dashboardFiles.ReadFile("dashboard/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range staticKeys(t, page) {
		need(k)
	}
	_ = fs.WalkDir(dashboardFiles, "dashboard", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".js") || strings.HasSuffix(p, "/de.js") {
			return nil
		}
		js, _ := dashboardFiles.ReadFile(p)
		for _, m := range trCall.FindAllSubmatch(js, -1) {
			var k string
			if err := json.Unmarshal(append(append([]byte{'"'}, m[1]...), '"'), &k); err != nil {
				t.Errorf("%s: a tr() key that does not read: %s", p, m[1])
				continue
			}
			need(k)
		}
		// A value from the data, trv("did", "block"): its German is "did:block".
		for _, m := range trvCall.FindAllSubmatch(js, -1) {
			need(string(m[1]) + ":" + string(m[2]))
		}
		return nil
	})
	// The pages served here: each en("...") of this package, and each text
	// its templates translate.
	goFiles, _ := filepath.Glob("*.go")
	for _, p := range goFiles {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		src, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range []*regexp.Regexp{goEn, tmplTr} {
			for _, m := range re.FindAllSubmatch(src, -1) {
				k, err := strconv.Unquote(`"` + string(m[1]) + `"`)
				if err != nil {
					t.Errorf("%s: a text that does not read: %s", p, m[1])
					continue
				}
				need(k)
			}
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		data, _ := json.MarshalIndent(missing, "", "  ")
		t.Errorf("%d texts without German:\n%s", len(missing), data)
	}
	for k, v := range dict {
		if strings.TrimSpace(v) == "" {
			t.Errorf("an empty German for %q", k)
		}
		names := func(s string) string {
			var out []string
			for _, m := range varName.FindAllStringSubmatch(s, -1) {
				out = append(out, m[1])
			}
			sort.Strings(out)
			return strings.Join(out, " ")
		}
		if names(k) != names(v) {
			t.Errorf("German for %q has other {names}: %q", k, v)
		}
	}
}

// de.js holds each text once: of two, the later one wins in the page and
// in the server alike, and changes the German of the other place unseen.
func TestGermanOnce(t *testing.T) {
	raw, err := dashboardFiles.ReadFile("dashboard/de.js")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw[bytes.IndexByte(raw, '{'):]))
	if _, err := dec.Token(); err != nil { // {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dec.Token(); err != nil { // its German
			t.Fatal(err)
		}
		if s := k.(string); seen[s] {
			t.Errorf("de.js has %q twice", s)
		} else {
			seen[s] = true
		}
	}
}
