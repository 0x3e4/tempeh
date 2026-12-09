// Package agentsearch lets AI agents search a site's content: tempeh
// crawls the pages of a host as an anonymous visitor would see them,
// keeps them as Markdown in pieces of about a thousand tokens, and
// answers /.well-known/search with the pieces that match best (BM25),
// each with its page's address. An agent reads what the site says,
// where it says it, without crawling it itself.
package agentsearch

import (
	"math"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Chunk is a piece of a page: its address, the page's title, the
// headings it stands under and its text, as Markdown.
type Chunk struct {
	URL     string `json:"url"`
	Title   string `json:"title,omitempty"`
	Heading string `json:"heading,omitempty"`
	Text    string `json:"text"`
}

// Hit is a chunk that matches a query, and how well (BM25, higher is
// better).
type Hit struct {
	Chunk
	Score float64 `json:"score"`
}

// Index is an inverted index of a host's chunks. It is built once and
// read by any number of searches at once; a new crawl builds a new one.
type Index struct {
	Chunks []Chunk
	terms  map[string][]posting
	length []int32 // each chunk's terms
	avg    float64
}

type posting struct {
	chunk int32
	tf    uint16
}

// BM25's two knobs, as most engines set them.
const (
	k1 = 1.2
	b  = 0.75
)

// Bounds of what a token is.
const (
	maxToken  = 40
	maxQuery  = 512 // bytes of a query
	maxTerms  = 16  // terms of a query
	MaxHits   = 10
	snippetAt = 4000 // characters of a chunk an answer gives
)

// Build makes the index of chunks.
func Build(chunks []Chunk) *Index {
	ix := &Index{Chunks: chunks, terms: map[string][]posting{}, length: make([]int32, len(chunks))}
	total := 0
	for i, c := range chunks {
		counts := map[string]int{}
		n := 0
		// The title and headings count as the chunk's own words, as they
		// say what it is about.
		for _, t := range Tokens(c.Title + " " + c.Heading + " " + c.Text) {
			counts[t]++
			n++
		}
		ix.length[i] = int32(n)
		total += n
		for t, f := range counts {
			ix.terms[t] = append(ix.terms[t], posting{chunk: int32(i), tf: uint16(min(f, math.MaxUint16))})
		}
	}
	if len(chunks) > 0 {
		ix.avg = float64(total) / float64(len(chunks))
	}
	return ix
}

// Tokens splits text into the terms the index keeps: runs of letters and
// digits, lower case, each at most maxToken long; single letters go.
// Writing without spaces between words (Chinese, Japanese, Korean, Thai)
// is split into each pair of characters in a row, so a word of two
// finds the text it stands in.
func Tokens(s string) []string {
	var out []string
	start := -1
	var dense []rune // a run of writing without spaces
	flushDense := func() {
		switch len(dense) {
		case 0:
		case 1:
			out = append(out, string(dense))
		default:
			for i := 0; i+1 < len(dense); i++ {
				out = append(out, string(dense[i:i+2]))
			}
		}
		dense = dense[:0]
	}
	flush := func(end int) {
		if start < 0 {
			return
		}
		t := strings.ToLower(s[start:end])
		start = -1
		if utf8.RuneCountInString(t) < 2 && !(len(t) == 1 && t[0] >= '0' && t[0] <= '9') {
			return
		}
		if len(t) > maxToken {
			t = t[:maxToken]
			for !utf8.ValidString(t) {
				t = t[:len(t)-1]
			}
		}
		out = append(out, t)
	}
	for i, r := range s {
		switch {
		case denseScript(r):
			flush(i)
			dense = append(dense, r)
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			flushDense()
			if start < 0 {
				start = i
			}
		default:
			flushDense()
			flush(i)
		}
	}
	flushDense()
	flush(len(s))
	return out
}

// denseScript reports whether r belongs to a writing that puts no spaces
// between words.
func denseScript(r rune) bool {
	return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul, unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar)
}

// Search finds the chunks that match q best, at most n (MaxHits). A term
// in more than half the chunks says little of any (BM25 gives it almost
// nothing) and costs the most: it is left out, unless the query has no
// other.
func (ix *Index) Search(q string, n int) []Hit {
	return ix.rank(q, max(1, min(n, MaxHits)))
}

// searchPool is how many chunks SearchFor ranks for n of them: more, so
// an answer stays full where some pages are not the asker's to read; few,
// as each page among them is judged for the asker.
const searchPool = 2

// SearchFor is Search of the pages allow lets the asker read: of the best
// searchPool×n chunks, the first n whose page (Chunk.URL) it allows, in
// order. allow is asked once a page, and nil allows every one.
func (ix *Index) SearchFor(q string, n int, allow func(page string) bool) []Hit {
	if allow == nil {
		return ix.Search(q, n)
	}
	n = max(1, min(n, MaxHits))
	pool := ix.rank(q, searchPool*n)
	pages := map[string]bool{}
	hits := pool[:0]
	for _, h := range pool {
		ok, asked := pages[h.URL]
		if !asked {
			ok = allow(h.URL)
			pages[h.URL] = ok
		}
		if ok {
			if hits = append(hits, h); len(hits) == n {
				break
			}
		}
	}
	return hits
}

// rank is the best n chunks for q (Search), n not bounded here.
func (ix *Index) rank(q string, n int) []Hit {
	if ix == nil || len(ix.Chunks) == 0 {
		return nil
	}
	if len(q) > maxQuery {
		q = q[:maxQuery]
	}
	var terms []string
	seen := map[string]bool{}
	for _, t := range Tokens(q) {
		if !seen[t] && len(ix.terms[t]) > 0 && len(terms) < maxTerms {
			seen[t] = true
			terms = append(terms, t)
		}
	}
	common := len(ix.Chunks) / 2
	if len(ix.Chunks) < 1000 {
		common = len(ix.Chunks) // a small index: every term, as it costs nothing
	}
	var rare []string
	for _, t := range terms {
		if len(ix.terms[t]) <= common {
			rare = append(rare, t)
		}
	}
	if len(rare) == 0 && len(terms) > 0 {
		sort.Slice(terms, func(i, j int) bool { return len(ix.terms[terms[i]]) < len(ix.terms[terms[j]]) })
		rare = terms[:1]
	}
	N := float64(len(ix.Chunks))
	scores := make([]float64, len(ix.Chunks))
	var touched []int32
	for _, t := range rare {
		ps := ix.terms[t]
		idf := math.Log(1 + (N-float64(len(ps))+0.5)/(float64(len(ps))+0.5))
		for _, p := range ps {
			tf := float64(p.tf)
			l := float64(ix.length[p.chunk])
			if scores[p.chunk] == 0 {
				touched = append(touched, p.chunk)
			}
			scores[p.chunk] += idf * tf * (k1 + 1) / (tf + k1*(1-b+b*l/ix.avg))
		}
	}
	// The best n, kept in order as they come: n is small.
	best := make([]int32, 0, n+1)
	better := func(a, c int32) bool {
		if scores[a] != scores[c] {
			return scores[a] > scores[c]
		}
		return ix.Chunks[a].URL < ix.Chunks[c].URL
	}
	for _, i := range touched {
		if len(best) == n && !better(i, best[n-1]) {
			continue
		}
		at := sort.Search(len(best), func(k int) bool { return better(i, best[k]) })
		best = append(best, 0)
		copy(best[at+1:], best[at:])
		best[at] = i
		if len(best) > n {
			best = best[:n]
		}
	}
	hits := make([]Hit, len(best))
	for k, i := range best {
		hits[k] = Hit{Chunk: ix.Chunks[i], Score: math.Round(scores[i]*1000) / 1000}
		hits[k].Text = cutText(hits[k].Text, snippetAt)
	}
	return hits
}

func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	if i := strings.LastIndexAny(s, "\n "); i > n/2 {
		s = s[:i]
	}
	return s + " …"
}
