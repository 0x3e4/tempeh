package agentsearch

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func docs() site {
	return site{
		"/":        page(`<title>Docs</title><main><h1>Docs</h1><p>Start with <a href="/install">install</a>.</p></main>`),
		"/install": page(`<title>Install</title><main><h1>Install</h1><p>Run tempeh with docker compose up.</p></main>`),
	}
}

// Two workers on one data directory: one crawls, the other reads what it
// wrote; both answer.
func TestServiceSharesTheIndex(t *testing.T) {
	dir := t.TempDir()
	var fetched atomic.Int32
	s := docs()
	get := func(ctx context.Context, host, target string, max int64) (*Fetched, error) {
		fetched.Add(1)
		return s.get(ctx, host, target, max)
	}
	a := &Service{Dir: dir, Get: get}
	b := &Service{Dir: dir, Get: get}
	for _, w := range []*Service{a, b} {
		w.Configure([]string{"docs.example.com"}, Options{Every: time.Millisecond}, time.Hour, "https")
	}
	a.tick(context.Background())
	after := fetched.Load()
	if after == 0 {
		t.Fatal("nothing crawled")
	}
	b.tick(context.Background())
	if fetched.Load() != after {
		t.Fatal("the second worker crawled again")
	}
	for _, w := range []*Service{a, b} {
		st := w.Statuses()
		if len(st) != 1 || st[0].Pages != 2 || st[0].Chunks < 2 {
			t.Fatalf("%+v", st)
		}
	}
	// Asked for, it crawls again at once.
	if !b.CrawlNow("docs.example.com") || b.CrawlNow("other.example.com") {
		t.Fatal("crawl now")
	}
	b.tick(context.Background())
	if fetched.Load() == after {
		t.Fatal("not crawled again when asked")
	}
	// A host no longer named is let go of.
	a.Configure(nil, Options{}, time.Hour, "https")
	if a.Serves("docs.example.com") || len(a.Statuses()) != 0 {
		t.Fatal("still served")
	}
}

func TestServe(t *testing.T) {
	s := &Service{Dir: t.TempDir(), Get: docs().get}
	s.Configure([]string{"docs.example.com"}, Options{Every: time.Millisecond}, time.Hour, "https")
	ask := func(method, target, ctype, accept, body string) (int, http.Header, string) {
		r := httptest.NewRequest(method, "https://docs.example.com"+target, strings.NewReader(body))
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		if accept != "" {
			r.Header.Set("Accept", accept)
		}
		w := httptest.NewRecorder()
		s.Serve(w, r, "docs.example.com", nil)
		b, _ := io.ReadAll(w.Result().Body)
		return w.Code, w.Result().Header, string(b)
	}
	// Before the index is built: try later.
	if code, h, _ := ask("GET", Path+"?q=docker", "", "", ""); code != 503 || h.Get("Retry-After") == "" {
		t.Fatal(code)
	}
	s.tick(context.Background())
	code, h, body := ask("GET", Path+"?q=docker+compose", "", "", "")
	if code != 200 || h.Get("Content-Type") != "text/markdown; charset=utf-8" ||
		!strings.Contains(body, "query: \"docker compose\"") || !strings.Contains(body, "## 1. [Install › Install](https://docs.example.com/install)") ||
		!strings.Contains(body, "Run tempeh with docker compose up.") {
		t.Fatalf("%d %v\n%s", code, h, body)
	}
	var ans Answer
	code, _, body = ask("QUERY", Path, "application/json", "application/json", `{"q":"docker"}`)
	if code != 200 || json.Unmarshal([]byte(body), &ans) != nil || len(ans.Results) != 1 || ans.Results[0].URL != "https://docs.example.com/install" {
		t.Fatalf("%d %s", code, body)
	}
	// No score: it is reckoned over pages the asker may not read too.
	if strings.Contains(body, "score") {
		t.Errorf("the answer gives a score: %s", body)
	}
	if _, _, md := ask("GET", Path+"?q=docker", "", "", ""); strings.Contains(md, "score") {
		t.Errorf("the answer gives a score: %s", md)
	}
	if code, _, body = ask("POST", Path, "text/plain", "", "install"); code != 200 || !strings.Contains(body, "/install") {
		t.Fatalf("%d %s", code, body)
	}
	if code, _, body = ask("GET", Path+"?q=nothing+here", "", "", ""); code != 200 || !strings.Contains(body, "Nothing on this site matches") {
		t.Fatalf("%d %s", code, body)
	}
	// No query: how to search.
	if code, _, body = ask("GET", Path, "", "", ""); code != 200 || !strings.Contains(body, "endpoint: \"https://docs.example.com/.well-known/search?q={query}\"") {
		t.Fatalf("%d %s", code, body)
	}
	if code, _, _ = ask("DELETE", Path, "", "", ""); code != 405 {
		t.Fatal(code)
	}
	if code, _, _ = ask("POST", Path, "text/plain", "", strings.Repeat("x", 5000)); code != 413 {
		t.Fatal(code)
	}
	if code, _, _ = ask("POST", Path, "application/json", "", `{"q":`); code != 400 {
		t.Fatal(code)
	}
}

// A crawl that reads nothing waits an hour, not a minute.
func TestServiceBacksOff(t *testing.T) {
	var fetched atomic.Int32
	get := func(ctx context.Context, host, target string, max int64) (*Fetched, error) {
		fetched.Add(1)
		return &Fetched{Status: 503}, nil
	}
	s := &Service{Dir: t.TempDir(), Get: get}
	s.Configure([]string{"docs.example.com"}, Options{Every: time.Millisecond}, 24*time.Hour, "https")
	s.tick(context.Background())
	n := fetched.Load()
	s.tick(context.Background())
	s.tick(context.Background())
	if fetched.Load() != n {
		t.Fatalf("crawled again at once: %d then %d", n, fetched.Load())
	}
	if st := s.Statuses(); st[0].Report.Error == "" {
		t.Fatalf("%+v", st)
	}
}
