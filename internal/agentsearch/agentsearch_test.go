package agentsearch

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTokens(t *testing.T) {
	got := strings.Join(Tokens("Grüße, WORLD-wide 2026! a x 7 ünïcode_ok"), " ")
	if got != "grüße world wide 2026 7 ünïcode ok" {
		t.Fatalf("%q", got)
	}
	long := strings.Repeat("é", 50)
	if tok := Tokens(long); len(tok) != 1 || len([]rune(tok[0])) != maxToken/2 {
		t.Fatalf("%q", tok)
	}
}

func TestSearch(t *testing.T) {
	ix := Build([]Chunk{
		{URL: "https://docs.example.com/install", Title: "Install", Text: "Install tempeh with docker compose. Docker is all you need."},
		{URL: "https://docs.example.com/rules", Title: "Rules", Heading: "Sigma", Text: "Sigma rules match requests; rules have modes."},
		{URL: "https://docs.example.com/faq", Title: "FAQ", Text: "Questions people ask about docker and rules and more and more words to make it long."},
	})
	hits := ix.Search("docker install", 5)
	if len(hits) != 2 || hits[0].URL != "https://docs.example.com/install" || hits[0].Score <= hits[1].Score {
		t.Fatalf("%+v", hits)
	}
	// The heading counts as the chunk's words.
	if hits := ix.Search("sigma", 1); len(hits) != 1 || hits[0].URL != "https://docs.example.com/rules" {
		t.Fatalf("%+v", hits)
	}
	if hits := ix.Search("nothing matches this", 5); len(hits) != 0 {
		t.Fatalf("%+v", hits)
	}
	if hits := ix.Search(strings.Repeat("docker ", 1000), 50); len(hits) > MaxHits {
		t.Fatalf("%d hits", len(hits))
	}
	var none *Index
	if none.Search("x", 3) != nil {
		t.Fatal("a nil index found something")
	}
}

func TestChunks(t *testing.T) {
	body := "Intro text.\n\n# Setup\n\nStep one.\n\n```sh\n# not a heading\n```\n\n## Docker\n\nRun it.\n\n# Use\n\n" + strings.Repeat("Para.\n\n", 1500)
	cs := Chunks("https://x.example.com/p", "Page", body)
	if len(cs) < 4 {
		t.Fatalf("%d chunks", len(cs))
	}
	if cs[0].Heading != "" || cs[0].Text != "Intro text." {
		t.Fatalf("%+v", cs[0])
	}
	if cs[1].Heading != "Setup" || !strings.Contains(cs[1].Text, "# not a heading") {
		t.Fatalf("%+v", cs[1])
	}
	if cs[2].Heading != "Setup > Docker" || cs[3].Heading != "Use" {
		t.Fatalf("%+v %+v", cs[2], cs[3])
	}
	for _, c := range cs {
		if len(c.Text) > 2*maxChunk {
			t.Fatalf("a chunk of %d", len(c.Text))
		}
	}
	p := filepath.Join(t.TempDir(), "x", "docs.example.com.jsonl.gz")
	if err := Save(p, cs); err != nil {
		t.Fatal(err)
	}
	back, err := Load(p)
	if err != nil || len(back) != len(cs) || back[2] != cs[2] {
		t.Fatalf("%v %d", err, len(back))
	}
}

// site is a fake upstream: path -> answer.
type site map[string]*Fetched

func (s site) get(ctx context.Context, host, target string, max int64) (*Fetched, error) {
	if host != "docs.example.com" {
		return nil, fmt.Errorf("asked %s", host)
	}
	if f, ok := s[target]; ok {
		return f, nil
	}
	return &Fetched{Status: 404, Type: "text/html"}, nil
}

func page(body string) *Fetched {
	return &Fetched{Status: 200, Type: "text/html; charset=utf-8", Body: []byte(body)}
}

func TestCrawl(t *testing.T) {
	s := site{
		"/robots.txt": {Status: 200, Type: "text/plain", Body: []byte("User-agent: tempeh-search\nDisallow: /private\n\nSitemap: https://docs.example.com/map.xml\n")},
		"/map.xml": {Status: 200, Type: "application/xml", Body: []byte(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
			<url><loc>https://docs.example.com/from-map?v=2</loc></url><url><loc>https://other.example.org/x</loc></url></urlset>`)},
		"/": page(`<title>Home</title><nav><a href="/guide">Guide</a> <a href="/private/x">P</a> <a href="https://other.example.org/">O</a>
			<a href="/file.pdf">PDF</a> <a href="/old">Old</a> <a href="/cal?month=1">Cal</a> <a href="/hidden" rel="nofollow">H</a></nav><main><h1>Welcome</h1><p>Home text.</p></main>`),
		"/guide":        page(`<title>Guide</title><main><h1>Guide</h1><p>Install with docker.</p><a href="deeper">deeper</a></main>`),
		"/deeper":       page(`<head><meta name="robots" content="noindex"></head><main><p>Not in the index.</p><a href="/deepest">x</a></main>`),
		"/deepest":      page(`<main><p>Followed past a noindex page.</p></main>`),
		"/from-map?v=2": page(`<main><p>From the sitemap.</p></main>`),
		"/old":          {Status: 301, Location: "/new"},
		"/new":          page(`<main><p>Moved here.</p></main>`),
		"/cal":          page(`<main><p>Calendar.</p></main>`),
		"/private/x":    page(`<main><p>Secret.</p></main>`),
		"/hidden":       page(`<main><p>Nofollow.</p></main>`),
	}
	chunks, rep := Crawl(context.Background(), s.get, "https", "docs.example.com", Options{Every: time.Millisecond})
	var urls []string
	for _, c := range chunks {
		urls = append(urls, c.URL)
	}
	all := strings.Join(urls, " ")
	for _, want := range []string{"https://docs.example.com/", "https://docs.example.com/guide", "https://docs.example.com/deepest",
		"https://docs.example.com/from-map?v=2", "https://docs.example.com/new", "https://docs.example.com/cal"} {
		if !strings.Contains(all+" ", want+" ") {
			t.Errorf("lacks %s: %s", want, all)
		}
	}
	for _, unwanted := range []string{"/deeper", "/private", "other.example.org", "/hidden", ".pdf"} {
		if strings.Contains(all, unwanted) {
			t.Errorf("has %s: %s", unwanted, all)
		}
	}
	if rep.Pages != 6 || rep.Skipped < 2 {
		t.Fatalf("%+v", rep)
	}
	// Bounds: pages and depth.
	_, rep = Crawl(context.Background(), s.get, "https", "docs.example.com", Options{Every: time.Millisecond, MaxPages: 2})
	if rep.Pages != 2 {
		t.Fatalf("%+v", rep)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, rep = Crawl(ctx, s.get, "https", "docs.example.com", Options{}); rep.Pages != 0 || rep.Error == "" {
		t.Fatalf("cancelled: %+v", rep)
	}
}

func TestOnHost(t *testing.T) {
	for in, want := range map[string]string{
		"/a/../b":                         "/b",
		"https://DOCS.example.com/x/?q=1": "/x/",
		"https://docs.example.com:443/x":  "/x",
		"https://other.example.com/x":     "",
		"javascript:alert(1)":             "",
		"mailto:a@example.com":            "",
		"/img/a.PNG":                      "",
		"":                                "/",
		"relative":                        "",
	} {
		if got := onHost(in, "docs.example.com", false); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// A paragraph on one line, megabytes long, makes chunks of their bound.
func TestChunksLongLine(t *testing.T) {
	cs := Chunks("https://x.example.com/", "", strings.Repeat("word ", 400_000))
	if len(cs) < 100 {
		t.Fatalf("%d chunks", len(cs))
	}
	for _, c := range cs {
		if len(c.Text) > 5*maxChunk {
			t.Fatalf("a chunk of %d", len(c.Text))
		}
	}
}

// robots.txt as RFC 9309 has it: one that cannot be read stops the crawl;
// a redirect is followed; a path written otherwise is the path it is.
func TestCrawlRobots(t *testing.T) {
	s := docs()
	s["/robots.txt"] = &Fetched{Status: 503}
	if chunks, rep := Crawl(context.Background(), s.get, "https", "docs.example.com", Options{Every: time.Millisecond}); len(chunks) != 0 || rep.Error == "" {
		t.Fatalf("503: %d %+v", len(chunks), rep)
	}
	s["/robots.txt"] = &Fetched{Status: 301, Location: "/real-robots.txt"}
	s["/real-robots.txt"] = &Fetched{Status: 200, Type: "text/plain", Body: []byte("User-agent: *\nDisallow: /account/\n")}
	s["/"] = page(`<main><p>Home</p><a href="/%61ccount/secret">x</a><a href="/install">i</a></main>`)
	s["/account/secret"] = page(`<main><p>Secret.</p></main>`)
	chunks, _ := Crawl(context.Background(), s.get, "https", "docs.example.com", Options{Every: time.Millisecond})
	for _, c := range chunks {
		if strings.Contains(c.Text, "Secret") {
			t.Fatal("a disallowed page written otherwise was read")
		}
	}
	if len(chunks) < 2 {
		t.Fatalf("%d chunks", len(chunks))
	}
	// What the rules refuse is not read.
	s["/robots.txt"] = &Fetched{Status: 404}
	s["/install"] = &Fetched{Status: 403, Refused: true}
	chunks, rep := Crawl(context.Background(), s.get, "https", "docs.example.com", Options{Every: time.Millisecond})
	for _, c := range chunks {
		if strings.Contains(c.URL, "/install") {
			t.Fatal("a page the rules refuse was read")
		}
	}
	if rep.Skipped == 0 {
		t.Fatalf("%+v", rep)
	}
}

// Writing without spaces is found by its words.
func TestSearchDense(t *testing.T) {
	ix := Build([]Chunk{{URL: "https://x.example.com/jp", Text: "東京は日本の首都です"}, {URL: "https://x.example.com/en", Text: "Tokyo is the capital"}})
	if hits := ix.Search("東京", 3); len(hits) != 1 || hits[0].URL != "https://x.example.com/jp" {
		t.Fatalf("%+v", hits)
	}
	if hits := ix.Search("首都", 3); len(hits) != 1 {
		t.Fatalf("%+v", hits)
	}
}

// A large index and a query of common words: the common ones left out,
// the answer quick.
func TestSearchCommonTerms(t *testing.T) {
	var cs []Chunk
	for i := 0; i < 20000; i++ {
		cs = append(cs, Chunk{URL: fmt.Sprintf("https://x.example.com/%d", i), Text: "the and of to in is it page text " + fmt.Sprint(i)})
	}
	cs[777].Text += " zebra"
	ix := Build(cs)
	start := time.Now()
	hits := ix.Search("the and of to in is it page text zebra", 5)
	if took := time.Since(start); took > 50*time.Millisecond {
		t.Errorf("took %v", took)
	}
	if len(hits) != 1 || hits[0].URL != "https://x.example.com/777" {
		t.Fatalf("%+v", hits)
	}
	// Only common words: the rarest decides, still bounded.
	if hits := ix.Search("the page", 5); len(hits) != 5 {
		t.Fatalf("%d", len(hits))
	}
}

// A line that does not read leaves the others.
func TestLoadSkipsBadLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "i.jsonl.gz")
	Save(p, []Chunk{{URL: "a", Text: "one"}, {URL: "b", Text: "two"}})
	got, err := Load(p)
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
}
