package labyrinth

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"
)

// The same seed writes the same page; another seed another one. Pages hold
// the links given, escaped, and text that reads like sentences.
func TestPage(t *testing.T) {
	m, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	page := func(seed uint64, links []Link) string {
		var b bytes.Buffer
		if err := m.Page(&b, rand.New(rand.NewPCG(seed, 1)), links); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	links := []Link{{Href: "/notes/quiet-river-abcdefghij", Text: "quiet river"}, {Href: `/x?a=1&b="2"`, Text: "<b>bold</b>"}}
	a, again, other := page(1, links), page(1, links), page(2, links)
	if a != again {
		t.Fatal("the same seed wrote another page")
	}
	if a == other {
		t.Fatal("another seed wrote the same page")
	}
	for _, want := range []string{`<meta name="robots" content="noindex">`, `<a href="/notes/quiet-river-abcdefghij">quiet river</a>`,
		`href="/x?a=1&amp;b=&#34;2&#34;"`, `&lt;b&gt;bold&lt;/b&gt;`, "<h1>", "</html>"} {
		if !strings.Contains(a, want) {
			t.Errorf("no %s in the page", want)
		}
	}
	if n := strings.Count(a, "<p>"); n < 1 || len(a) < 1500 {
		t.Errorf("a thin page: %d paragraphs, %d bytes", n, len(a))
	}
	// Sentences start upper case and end with a stop.
	r := rand.New(rand.NewPCG(7, 7))
	for range 200 {
		s := m.Sentence(r)
		if s == "" || s[0] < 'A' || s[0] > 'Z' || !strings.ContainsAny(s[len(s)-1:], ".!?") || len(strings.Fields(s)) < 3 {
			t.Fatalf("not a sentence: %q", s)
		}
	}
}

// A corpus of one's own takes over; one too small is refused.
func TestCorpus(t *testing.T) {
	if _, err := New("only a few words here."); err == nil {
		t.Fatal("a tiny corpus was taken")
	}
	own := strings.Repeat("Zebras gallop across distant savannas while quiet herons wade nearby. ", 40)
	m, err := New(own)
	if err != nil {
		t.Fatal(err)
	}
	if s := m.Sentence(rand.New(rand.NewPCG(1, 1))); !strings.Contains(strings.ToLower(s), "zebras") && !strings.Contains(s, "herons") {
		t.Fatalf("not from the corpus given: %q", s)
	}
}
