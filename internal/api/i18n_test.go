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

// shownTexts are the texts the dashboard shows: the static text of its
// page, each tr("...") of its scripts, each trv("kind", "value") as
// "kind:value", and the texts of the pages served here (sign-in, consent).
func shownTexts(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	page, err := dashboardFiles.ReadFile("dashboard/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range staticKeys(t, page) {
		seen[k] = true
	}
	langFile := map[string]bool{}
	for _, d := range langs {
		langFile["dashboard/"+d.file] = true
	}
	_ = fs.WalkDir(dashboardFiles, "dashboard", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".js") || langFile[p] {
			return nil
		}
		js, _ := dashboardFiles.ReadFile(p)
		for _, m := range trCall.FindAllSubmatch(js, -1) {
			var k string
			if err := json.Unmarshal(append(append([]byte{'"'}, m[1]...), '"'), &k); err != nil {
				t.Errorf("%s: a tr() key that does not read: %s", p, m[1])
				continue
			}
			seen[k] = true
		}
		for _, m := range trvCall.FindAllSubmatch(js, -1) {
			seen[string(m[1])+":"+string(m[2])] = true
		}
		return nil
	})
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
				seen[k] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Every text the dashboard shows is in every language it speaks (de.js,
// es.js, fr.js, zh.js), with the same {names}. A key a language leaves as
// English (a name, a unit) is in its file as itself.
func TestTranslationsComplete(t *testing.T) {
	shown := shownTexts(t)
	if len(shown) < 100 {
		t.Fatalf("only %d texts found: the scan is broken", len(shown))
	}
	names := func(s string) string {
		var out []string
		for _, m := range varName.FindAllStringSubmatch(s, -1) {
			out = append(out, m[1])
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	for l, d := range langs {
		dict := texts[l] // read at start: a file that does not parse stops the package's tests there
		var missing []string
		for _, k := range shown {
			if _, ok := dict[k]; !ok {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			data, _ := json.MarshalIndent(missing, "", "  ")
			t.Errorf("%s: %d texts without a translation:\n%s", d.file, len(missing), data)
		}
		for k, v := range dict {
			if strings.TrimSpace(v) == "" {
				t.Errorf("%s: an empty translation of %q", d.file, k)
			}
			if names(k) != names(v) {
				t.Errorf("%s: %q has other {names}: %q", d.file, k, v)
			}
		}
	}
}

// The language files hold the same texts: one that only some have is a
// text the others lost, or one no page shows any more.
func TestTranslationsAlike(t *testing.T) {
	ref := texts["de"]
	for l, d := range langs {
		for k := range texts[l] {
			if _, ok := ref[k]; !ok {
				t.Errorf("%s has %q, de.js does not", d.file, k)
			}
		}
		for k := range ref {
			if _, ok := texts[l][k]; !ok {
				t.Errorf("de.js has %q, %s does not", k, d.file)
			}
		}
	}
}

// Each language file holds each text once: of two, the later one wins in
// the page and in the server alike, and changes the other place unseen.
func TestTranslationsOnce(t *testing.T) {
	for _, d := range langs {
		raw, err := dashboardFiles.ReadFile("dashboard/" + d.file)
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
			if _, err := dec.Token(); err != nil { // its translation
				t.Fatal(err)
			}
			if s := k.(string); seen[s] {
				t.Errorf("%s has %q twice", d.file, s)
			} else {
				seen[s] = true
			}
		}
	}
}
