// Package labyrinth writes pages of plausible nonsense that link to more of
// them, for crawlers that take what they were refused. A page is made from
// a seed, so the same address always gives the same page, and from a word
// chain learned from a corpus: tempeh's own text, written for it, or one an
// operator gives. It is nonsense, not misinformation: no fact of the world
// is bent, the sentences just lead nowhere.
package labyrinth

import (
	_ "embed"
	"errors"
	"html"
	"io"
	"math/rand/v2"
	"strings"
	"unicode"
)

//go:embed corpus.txt
var defaultCorpus string

// Maze is a word chain to write pages with.
type Maze struct {
	next2  map[[2]string][]string // the words that follow two words
	next1  map[string][]string    // and one, when two give only one choice
	starts [][2]string            // the first two words of sentences
	words  []string               // plain words for titles, links and slugs
}

// minWords is the least a corpus needs to make pages that vary.
const minWords = 200

// New learns a maze from corpus; "" is tempeh's own text.
func New(corpus string) (*Maze, error) {
	if strings.TrimSpace(corpus) == "" {
		corpus = defaultCorpus
	}
	tokens := strings.Fields(corpus)
	if len(tokens) < minWords {
		return nil, errors.New("labyrinth: the corpus needs at least 200 words")
	}
	m := &Maze{next2: map[[2]string][]string{}, next1: map[string][]string{}}
	seen := map[string]bool{}
	for i, t := range tokens {
		if w := plain(t); len(w) >= 4 && !seen[w] {
			seen[w] = true
			m.words = append(m.words, w)
		}
		if i+1 < len(tokens) {
			m.next1[t] = append(m.next1[t], tokens[i+1])
		}
		if i+2 < len(tokens) {
			k := [2]string{t, tokens[i+1]}
			m.next2[k] = append(m.next2[k], tokens[i+2])
		}
		if (i == 0 || ends(tokens[i-1])) && i+1 < len(tokens) && !ends(t) {
			m.starts = append(m.starts, [2]string{t, tokens[i+1]})
		}
	}
	if len(m.starts) == 0 || len(m.words) < 10 {
		return nil, errors.New("labyrinth: the corpus needs sentences")
	}
	return m, nil
}

// plain is a token as a lowercase word of letters, or "".
func plain(t string) string {
	w := strings.ToLower(strings.TrimFunc(t, func(r rune) bool { return !unicode.IsLetter(r) }))
	for _, r := range w {
		if r < 'a' || r > 'z' {
			return ""
		}
	}
	return w
}

// ends reports whether a token ends a sentence.
func ends(t string) bool {
	return strings.HasSuffix(t, ".") || strings.HasSuffix(t, "!") || strings.HasSuffix(t, "?")
}

// Sentence is one sentence of 8 to 40 words.
func (m *Maze) Sentence(r *rand.Rand) string {
	s := m.starts[r.IntN(len(m.starts))]
	out := []string{s[0], s[1]}
	for len(out) < 40 {
		a, b := out[len(out)-2], out[len(out)-1]
		if ends(b) && len(out) >= 8 {
			break
		}
		choices := m.next2[[2]string{a, b}]
		if len(choices) < 2 {
			if more := m.next1[b]; len(more) > len(choices) {
				choices = more
			}
		}
		if len(choices) == 0 {
			break
		}
		out = append(out, choices[r.IntN(len(choices))])
	}
	text := strings.Join(out, " ")
	if !ends(text) {
		text = strings.TrimRight(text, ",;:") + "."
	}
	return upperFirst(text)
}

// Words is n plain words.
func (m *Maze) Words(r *rand.Rand, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = m.words[r.IntN(len(m.words))]
	}
	return out
}

// Title is a few words, the first upper case.
func (m *Maze) Title(r *rand.Rand) string {
	return upperFirst(strings.Join(m.Words(r, 2+r.IntN(4)), " "))
}

// Link is one link of a page.
type Link struct {
	Href string // escaped by Page
	Text string
}

// Page writes a page for r: a title, sections of paragraphs, and links.
func (m *Maze) Page(w io.Writer, r *rand.Rand, links []Link) error {
	e := html.EscapeString
	title := m.Title(r)
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n" +
		"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"robots\" content=\"noindex\">\n<title>")
	b.WriteString(e(title))
	b.WriteString("</title>\n</head>\n<body>\n<main>\n<article>\n<h1>")
	b.WriteString(e(title))
	b.WriteString("</h1>\n")
	for s := range 2 + r.IntN(3) {
		if s > 0 {
			b.WriteString("<h2>" + e(m.Title(r)) + "</h2>\n")
		}
		for range 1 + r.IntN(3) {
			b.WriteString("<p>")
			for i := range 3 + r.IntN(4) {
				if i > 0 {
					b.WriteByte(' ')
				}
				b.WriteString(e(m.Sentence(r)))
			}
			b.WriteString("</p>\n")
		}
	}
	b.WriteString("</article>\n")
	if len(links) > 0 {
		b.WriteString("<nav>\n<h2>" + e(m.Title(r)) + "</h2>\n<ul>\n")
		for _, l := range links {
			b.WriteString("<li><a href=\"" + e(l.Href) + "\">" + e(l.Text) + "</a></li>\n")
		}
		b.WriteString("</ul>\n</nav>\n")
	}
	b.WriteString("</main>\n<footer><p>" + e(m.Sentence(r)) + "</p></footer>\n</body>\n</html>\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func upperFirst(s string) string {
	for i, r := range s {
		return string(unicode.ToUpper(r)) + s[i+len(string(r)):]
	}
	return s
}
