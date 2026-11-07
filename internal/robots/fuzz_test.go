package robots

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzParse feeds Parse arbitrary files (they come from the upstream, or
// from whoever can write a site's robots.txt) and asks them about a URI.
func FuzzParse(f *testing.F) {
	f.Add([]byte(site), "GPTBot", "/private/x.pdf")
	f.Add([]byte("User-agent:\nDisallow: /\n"), "x", "/")
	f.Add([]byte("User-agent: /\nUser-agent: *\nDisallow: /a*b$\n"), "", "/ab")
	f.Add([]byte("\xef\xbb\xbfuser-AGENT : Bot # c\nallow:/\n"), "bot", "/")
	f.Fuzz(func(t *testing.T, data []byte, token, uri string) {
		Parse(data).Allowed(token, uri)
	})
}

// FuzzMatch checks match against the same pattern as a regular
// expression: "*" is any sequence, a final "$" anchors, the rest is a
// prefix. A difference is a URI a crawler is told one thing about and
// tempeh holds it to another.
func FuzzMatch(f *testing.F) {
	for _, s := range [][2]string{
		{"/private/", "/private/x"}, {"/*.pdf$", "/a/b.pdf"}, {"/*.pdf$", "/a.pdf?x"},
		{"/a*b*c", "/abbbc"}, {"*", ""}, {"$", ""}, {"/a$b", "/a$b"}, {"/**$", "/"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, pattern, uri string) {
		if !utf8.ValidString(pattern) || !utf8.ValidString(uri) {
			return // regexp reads invalid UTF-8 as U+FFFD; match compares bytes
		}
		p, anchored := strings.CutSuffix(pattern, "$")
		parts := strings.Split(p, "*")
		for i := range parts {
			parts[i] = regexp.QuoteMeta(parts[i])
		}
		expr := `(?s)^` + strings.Join(parts, ".*")
		if anchored {
			expr += `$`
		}
		want := regexp.MustCompile(expr).MatchString(uri)
		if got := match(pattern, uri); got != want {
			t.Fatalf("match(%q, %q) = %v, regexp %s says %v", pattern, uri, got, expr, want)
		}
	})
}
