package markdown

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// treeWeight is what the parser made of src: each node one, each
// attribute one more.
func treeWeight(t *testing.T, src []byte) int {
	t.Helper()
	doc, err := html.Parse(bytes.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		n += 1 + len(x.Attr)
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return n
}

// tokenWeight is what src's tokens are, counted alike, and how many.
func tokenWeight(src []byte) (weight, tokens int) {
	z := html.NewTokenizer(bytes.NewReader(src))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return weight, tokens
		}
		tokens++
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			_, more := z.TagName()
			weight++
			for more {
				_, _, more = z.TagAttr()
				weight++
			}
		case html.TextToken, html.CommentToken, html.DoctypeToken:
			weight++
		}
	}
}

// TestReconstructBoundsCopies: what the parser makes beyond the page's own
// elements is never more than the count says (and a few implied elements
// a token: html, head, body, tbody, tr, a p for a lone </p>), whatever the
// tags, so a page the count lets through cannot grow in the parser.
func TestReconstructBoundsCopies(t *testing.T) {
	vocab := []string{"<p>", "</p>", "<b>", "<b id=%d>", "</b>", "<i>", "</i>", "<a href=/%d>", "</a>",
		"<table>", "</table>", "<td>", "</td>", "<tr>", "<object>", "</object>", "<div>", "</div>", "y", "y",
		"y", "<br>", "</br>", "<svg><title>", "</title></svg>", "<template>", "</template>",
		"<font color=%d>", "</font>", "<nobr>", "</nobr>", "<select>", "</select>", "<li>", "<ul>", "<h1>",
		"</h1>", "<button>", "</button>", "<marquee>", "</marquee>", "<caption>", "<math><mi>",
		"</mi></math>", "<em class=%d>", "</em>", "<code>", "</code>", "<p>y", "<p>y", "<span>", "</span>",
		"<svg><style>", "</style>", "<math><textarea>", "</textarea>", "<svg><![CDATA[>", "]]>", "<svg>", "</svg>",
		"<script>", "</script>", "<svg><foreignObject>", "</foreignObject>"}
	rnd := rand.New(rand.NewPCG(1, 2))
	for i := range 400 {
		var b strings.Builder
		if i%2 == 0 {
			b.WriteString("<!doctype html>")
		}
		for range 300 + rnd.IntN(300) {
			v := vocab[rnd.IntN(len(vocab))]
			if strings.Contains(v, "%d") {
				v = fmt.Sprintf(v, rnd.IntN(1000))
			}
			b.WriteString(v)
		}
		spent, src := reconstructSpent([]byte(b.String()), 1<<60)
		own, tokens := tokenWeight(src)
		made := treeWeight(t, src)
		if extra := made - own; extra > spent+3*tokens+8 {
			t.Fatalf("doc %d: the parser made %d beyond its %d tokens' %d, the count said %d\n%s",
				i, extra, tokens, own, spent, src)
		}
	}
}

// The pages a run of the audit built, and those that go around a count
// of open and closed tags: each would make a tree hundreds or thousands
// of times its size, and goes as it is.
func TestReconstructRefusesBuiltPages(t *testing.T) {
	prefix := func(b *strings.Builder) {
		b.WriteString("<p>")
		for i := range 3 {
			fmt.Fprintf(b, "<b id=%d", i)
			for j := range 2000 {
				fmt.Fprintf(b, " a%d", j)
			}
			b.WriteString(">")
		}
		b.WriteString("x")
	}
	paras := strings.Repeat("<p>y", 500)
	plain := []string{"b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "u"}
	cases := map[string]func(*strings.Builder){
		"distinct attributes": func(b *strings.Builder) {
			b.WriteString("<!doctype html><html><body><p>")
			for i := range 500 {
				fmt.Fprintf(b, "<b id=%d>", i)
			}
			b.WriteString("x" + strings.Repeat("<p>y", 1000))
		},
		"bare tags": func(b *strings.Builder) {
			b.WriteString("<!doctype html><html><body><p>")
			for _, tag := range plain {
				b.WriteString(strings.Repeat("<"+tag+">", 3))
			}
			b.WriteString("x" + strings.Repeat("<p>y", 2000))
		},
		"ended out of scope": func(b *strings.Builder) { // quirks: <table> leaves the <p> open
			for i := range 300 {
				fmt.Fprintf(b, "<p><b id=%d><table></b></table>", i)
			}
			b.WriteString(strings.Repeat("<p>y", 3000))
		},
		"ended inside a marker": func(b *strings.Builder) {
			b.WriteString("<!doctype html><p>")
			for i := range 40 {
				fmt.Fprintf(b, "<b id=%d>", i)
			}
			b.WriteString("<object><b><b><b></b></b></b></object>" + strings.Repeat("<p>y", 3000))
		},
		"stray end tags": func(b *strings.Builder) {
			b.WriteString("<!doctype html><p>")
			for i := range 300 {
				fmt.Fprintf(b, "<i id=%d></b>", i)
			}
			b.WriteString(strings.Repeat("<p>y", 3000))
		},
		"SVG style": func(b *strings.Builder) { // markup to the parser, text to a plain tokenizer
			b.WriteString("<p>")
			for i := range 3 {
				fmt.Fprintf(b, "<b id=%d", i)
				for j := range 400 {
					fmt.Fprintf(b, " a%d", j)
				}
				b.WriteString(">")
			}
			b.WriteString("x<svg><style>" + strings.Repeat("<p>y", 3000))
		},
		"MathML textarea": func(b *strings.Builder) {
			b.WriteString("<!doctype html><p>")
			for i := range 200 {
				fmt.Fprintf(b, "<b id=%d>", i)
			}
			b.WriteString("x<math><textarea>" + strings.Repeat("<p>y", 3000))
		},
		// What reads as markup inside raw text can run past where the
		// parser, back in HTML, ends it.
		"comment in style": func(b *strings.Builder) { prefix(b); b.WriteString("<svg></svg><style><!--</style>" + paras) },
		"comment in title": func(b *strings.Builder) { prefix(b); b.WriteString("<svg></svg><title><!--</title>" + paras) },
		"comment in textarea": func(b *strings.Builder) {
			prefix(b)
			b.WriteString("<svg></svg><textarea><!--</textarea>" + paras)
		},
		"open quote in style": func(b *strings.Builder) { prefix(b); b.WriteString("<svg></svg><style><i title='</style>" + paras) },
		"comment in CDATA":    func(b *strings.Builder) { prefix(b); b.WriteString("<svg><![CDATA[><!--]]>" + paras) },
		"open quote in CDATA": func(b *strings.Builder) { prefix(b); b.WriteString("<svg><![CDATA[><i title=']]>" + paras) },
		"CDATA": func(b *strings.Builder) { // the end tags are the section's text
			b.WriteString("<!doctype html><p>")
			for i := range 200 {
				fmt.Fprintf(b, "<b id=%d>", i)
			}
			b.WriteString("x<svg><![CDATA[>" + strings.Repeat("</b>", 200) + "]]>" + strings.Repeat("<p>y", 3000))
		},
		"many attributes": func(b *strings.Builder) {
			b.WriteString("<!doctype html><p>")
			for i := range 3 {
				fmt.Fprintf(b, "<b id=%d", i)
				for j := range 400 {
					fmt.Fprintf(b, " a%d", j)
				}
				b.WriteString(">")
			}
			b.WriteString(strings.Repeat("<p>y", 3000))
		},
	}
	// Self-closing: the tokenizer still reads raw text after it.
	for _, c := range []string{"<svg><style/>", "<svg><script/>", "<svg><title/>", "<math><textarea/>",
		"<svg><xmp/>", "<svg><noscript/>", "<svg><plaintext/>"} {
		cases["self-closing "+c] = func(b *strings.Builder) { prefix(b); b.WriteString(c + paras) }
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			build(&b)
			src := []byte(b.String())
			own, _ := tokenWeight(src)
			if made := treeWeight(t, src); made < 8*own {
				t.Fatalf("the page makes only %d of its %d: no amplification to refuse", made, own)
			}
			// Refused, or what the parser reads of it (raw text after SVG
			// written &lt;) builds no more than the page.
			_, err := Convert(src, nil)
			if errors.Is(err, ErrTooMuch) {
				return
			}
			_, safe := reconstructSpent(src, 1<<60)
			own, _ = tokenWeight(safe)
			if made := treeWeight(t, safe); err != nil || made >= 8*own {
				t.Fatalf("Convert = %v, and the parser reads a page that makes %d of its %d", err, made, own)
			}
		})
	}
}

// Pages as people write them, sloppy ones too, still convert.
func TestReconstructKeepsPages(t *testing.T) {
	var links strings.Builder
	links.WriteString("<table>")
	for i := range 2000 {
		fmt.Fprintf(&links, "<tr><td><a href=/p/%d><b>Page %d</a><td><svg><title>icon</title></svg>", i, i)
	}
	cases := map[string]string{
		"one left open":   "<!doctype html><body><b>Intro" + strings.Repeat("<p>A paragraph of text.", 5000),
		"sloppy table":    links.String(),
		"closed properly": strings.Repeat("<p><b>bold</b> and <i>italic <a href=/x>link</a></i></p>", 5000),
		"unclosed links":  strings.Repeat("<li><a href=/x>item", 5000),
		"icons and scripts": "<!doctype html><body>" + strings.Repeat(`<a href=/x><svg viewBox="0 0 8 8"><title>Home</title><path d="M0 0h8v8z"/></svg> Home</a>`, 200) +
			"<script>for (let i = 0; i < n; i++) { if (a < b && c > d) { go(i) } }</script><style>p > b { color: red }</style>" +
			strings.Repeat("<p>A paragraph of <b>text</b>.", 5000),
	}
	for name, page := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Convert([]byte(page), nil); err != nil {
				t.Fatalf("Convert = %v", err)
			}
		})
	}
}

// What is written &lt; in raw text after SVG ends where the tokenizer
// ends it, past a </script> inside an escaped script too: the page the
// parser reads holds no markup the count did not see.
func TestReconstructRewriteKeepsEnds(t *testing.T) {
	var b strings.Builder
	b.WriteString("<p>")
	for i := range 200 {
		fmt.Fprintf(&b, "<b id=%d>", i)
	}
	b.WriteString("x<svg></svg><script><!--<script></script>-->" + strings.Repeat("<p>y", 2000) + "</script><p>end")
	spent, safe := reconstructSpent([]byte(b.String()), 1<<60)
	own, tokens := tokenWeight(safe)
	if extra := treeWeight(t, safe) - own; extra > spent+3*tokens+8 {
		t.Fatalf("the parser made %d beyond the page's own, the count said %d", extra, spent)
	}
	if !strings.Contains(string(safe), "&lt;!--&lt;script>&lt;/script>-->&lt;p>y") || !strings.HasSuffix(string(safe), "</script><p>end") {
		t.Errorf("rewritten as %q...", string(safe)[len(safe)-60:])
	}
}
