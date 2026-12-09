package edge

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/agentsearch"
)

// The search of a host: crawled from the upstream as an anonymous
// visitor, answered by tempeh once the rules let the request through, and
// named on the host's pages.
func TestAgentSearch(t *testing.T) {
	h := newHarness(t, "markdown:\n  hosts: [\"*\"]\n")
	svc := &agentsearch.Service{Dir: t.TempDir(), Get: h.srv.CrawlGet}
	svc.Configure([]string{"127.0.0.1"}, agentsearch.Options{Every: time.Millisecond}, time.Hour, "http")
	h.srv.AgentSearch = svc

	before := h.hits.Load()
	resp, body, ev := h.askFor("GET", agentsearch.Path+"?q=hello", agentHeaders)
	if resp.StatusCode != http.StatusServiceUnavailable || h.hits.Load() != before || ev.Decision.Action != "allow" {
		t.Fatalf("before the crawl: %d %q", resp.StatusCode, body)
	}
	svc.Refresh(context.Background())
	if st := svc.Statuses(); len(st) != 1 || st[0].Pages < 1 {
		t.Fatalf("%+v", st)
	}
	if ua := h.lastHdr.Get("User-Agent"); ua != agentsearch.Token || h.lastHdr.Get("Cookie") != "" {
		t.Fatalf("the crawl went as %q", ua)
	}
	// From an address of no one, not tempeh's own, which an app may trust.
	if xff := h.lastHdr.Get("X-Forwarded-For"); xff != visitorAddress || h.lastHdr.Get("X-Real-IP") != visitorAddress {
		t.Fatalf("the crawl came from %q", xff)
	}
	// What the rules keep from people, the crawl does not read.
	if !h.srv.crawlRefused("127.0.0.1", "/.git/config") || h.srv.crawlRefused("127.0.0.1", "/article") {
		t.Fatal("the rules' word on a crawl")
	}

	before = h.hits.Load()
	resp, body, _ = h.askFor("GET", agentsearch.Path+"?q=hello+read", agentHeaders)
	if resp.StatusCode != 200 || !strings.Contains(body, "/article") || !strings.Contains(body, "Read [more]") || h.hits.Load() != before {
		t.Fatalf("search: %d %q (upstream asked %d)", resp.StatusCode, body, h.hits.Load()-before)
	}

	// Named where an agent looks: a page's Link header, a Markdown page's
	// front matter.
	resp, _, _ = h.askFor("GET", "/article", browserHeaders)
	if !strings.Contains(resp.Header.Get("Link"), `</.well-known/search>; rel="search"`) {
		t.Fatalf("link: %v", resp.Header)
	}
	_, body, _ = h.askFor("GET", "/article", agentHeaders)
	if !strings.Contains(body, "agent:\n  endpoint: \"http://127.0.0.1") || !strings.Contains(body, "/.well-known/search?q={query}\"") {
		t.Fatalf("front matter: %q", body)
	}

	// The rules judge a search as any request.
	resp, _, ev = h.askFor("GET", agentsearch.Path+"?q=hello", map[string]string{"User-Agent": "sqlmap/1.8"})
	if resp.StatusCode != http.StatusForbidden || ev.Decision.Action != "block" {
		t.Fatalf("a refused search: %d", resp.StatusCode)
	}

	// A host without search: the path goes to the upstream as any other.
	svc.Configure(nil, agentsearch.Options{}, time.Hour, "http")
	before = h.hits.Load()
	h.askFor("GET", agentsearch.Path+"?q=hello", agentHeaders)
	if h.hits.Load() != before+1 {
		t.Fatal("not passed to the upstream")
	}
}

// A search gives a client no page the rules keep from it: a rule that
// refuses it a page by its network, or makes it prove itself first, holds
// for the page's text in an answer, though the crawl, as an anonymous
// visitor, read it. Judging the pages counts nothing: a rate on them is
// not used up by searches.
func TestAgentSearchKeepsRefusedPages(t *testing.T) {
	for _, c := range []struct {
		name, rules string
		shown       bool
	}{
		{"blocked by network", `  - id: no-net-articles
    when: req.path.startsWith("/article") && cidr("127.0.0.0/8").containsIP(req.ip)
    action: block
`, false},
		{"challenged", `  - id: challenge-articles
    when: req.path.startsWith("/article")
    action: challenge
`, false},
		{"tarpitted", `  - id: tarpit-articles
    when: req.path.startsWith("/article") && cidr("127.0.0.0/8").containsIP(req.ip)
    action: tarpit
`, false},
		{"another network blocked", `  - id: no-net-articles
    when: req.path.startsWith("/article") && cidr("198.51.100.0/24").containsIP(req.ip)
    action: block
`, true},
		{"a rate on the page", `  - id: article-rate
    when: req.path.startsWith("/article")
    action: block
    rate: {limit: 2, window: 1m, by: req.ip}
`, true},
	} {
		h := withRules(t, c.rules, "markdown:\n  hosts: [\"*\"]\n")
		svc := &agentsearch.Service{Dir: t.TempDir(), Get: h.srv.CrawlGet}
		svc.Configure([]string{"127.0.0.1"}, agentsearch.Options{Every: time.Millisecond}, time.Hour, "http")
		h.srv.AgentSearch = svc
		svc.Refresh(context.Background())
		if st := svc.Statuses(); len(st) != 1 || st[0].Pages < 1 {
			t.Fatalf("%s: crawl %+v", c.name, st)
		}
		for range 3 {
			resp, body, _ := h.askFor("GET", agentsearch.Path+"?q=hello+read", agentHeaders)
			if resp.StatusCode != 200 || strings.Contains(body, "/article") != c.shown || strings.Contains(body, "Read [more]") != c.shown {
				t.Fatalf("%s: search %d %q", c.name, resp.StatusCode, body)
			}
		}
		if !c.shown {
			// The page itself is refused this client as well, or slowed
			// (a tarpit, which a search must not get round).
			if resp, _, ev := h.askFor("GET", "/article", agentHeaders); resp.StatusCode == 200 && ev.Decision.Action != "tarpit" {
				t.Errorf("%s: the page itself: %d %s", c.name, resp.StatusCode, ev.Decision.Action)
			}
			continue
		}
		if resp, _, ev := h.askFor("GET", "/article", agentHeaders); resp.StatusCode != 200 {
			t.Errorf("%s: the page after searches: %d %+v", c.name, resp.StatusCode, ev.Decision)
		}
	}
}

// SearchFor fills its answer from further down where pages are not the
// asker's, and asks once a page.
func TestSearchForFills(t *testing.T) {
	var chunks []agentsearch.Chunk
	for i := range 20 {
		chunks = append(chunks, agentsearch.Chunk{URL: "https://x.example.com/p" + string(rune('a'+i%5)), Text: "zebra page"})
	}
	ix := agentsearch.Build(chunks)
	asked := map[string]int{}
	hits := ix.SearchFor("zebra", 4, func(page string) bool {
		asked[page]++
		return page == "https://x.example.com/pb"
	})
	if len(hits) != 4 {
		t.Fatalf("%d hits", len(hits))
	}
	for _, h := range hits {
		if h.URL != "https://x.example.com/pb" {
			t.Errorf("hit of %s", h.URL)
		}
	}
	for p, n := range asked {
		if n != 1 {
			t.Errorf("%s asked %d times", p, n)
		}
	}
}

// A rule on the backend a page's route takes holds for the page in a
// search: the probe's backend is the page's, not the search's.
func TestAgentSearchKeepsBackendPages(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			io.WriteString(w, `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>/internal/plan</loc></url></urlset>`)
		case strings.HasPrefix(r.URL.Path, "/internal/"):
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, `<html><head><title>Plan</title></head><body><main><h1>Plan</h1><p>The secret roadmap zebra.</p></main></body></html>`)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, `<html><body><main><p>Start.</p></main></body></html>`)
		}
	}))
	t.Cleanup(site.Close)
	h := withRules(t, `  - id: intranet-office-only
    when: req.backend == "intranet" && cidr("127.0.0.0/8").containsIP(req.ip)
    action: block
`, "backends: {intranet: {upstream: "+site.URL+"}, www: {upstream: "+site.URL+"}}\n"+
		"routes:\n  \"127.0.0.1\": [{path: /internal, backend: intranet}, {backend: www}]\n")
	svc := &agentsearch.Service{Dir: t.TempDir(), Get: h.srv.CrawlGet}
	svc.Configure([]string{"127.0.0.1"}, agentsearch.Options{Every: time.Millisecond}, time.Hour, "http")
	h.srv.AgentSearch = svc
	svc.Refresh(context.Background())
	if st := svc.Statuses(); len(st) != 1 || st[0].Pages < 2 {
		t.Fatalf("crawl %+v", st)
	}
	if resp, _, _ := h.askFor("GET", "/internal/plan", agentHeaders); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("the page itself: %d", resp.StatusCode)
	}
	resp, body, _ := h.askFor("GET", agentsearch.Path+"?q=roadmap+zebra", agentHeaders)
	if resp.StatusCode != 200 || strings.Contains(body, "secret") || strings.Contains(body, "/internal") {
		t.Fatalf("search %d %q", resp.StatusCode, body)
	}
}

// A page under an API that its document does not list is refused as
// api.unknown on a GET, so neither the crawl nor a search hands its text
// out: the crawl and the probe check the API as that GET does.
func TestAgentSearchKeepsAPIPages(t *testing.T) {
	const doc = `{"openapi":"3.1.0","info":{"title":"Shop","version":"1.0"},"servers":[{"url":"/api"}],"paths":{"/items":{"get":{"operationId":"list_items"}}}}`
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, doc)
		case "/api/items":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `[]`)
		case "/sitemap.xml":
			io.WriteString(w, `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>/api/staff/notes</loc></url><url><loc>/about</loc></url></urlset>`)
		case "/api/staff/notes":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, `<html><head><title>Notes</title></head><body><main><h1>Notes</h1><p>Wombat ledger figure 9137.</p></main></body></html>`)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, `<html><head><title>About</title></head><body><main><h1>About</h1><p>A wombat ledger of the shop.</p></main></body></html>`)
		}
	}))
	t.Cleanup(site.Close)
	h := withRules(t, "  - id: api-unknown-test\n    when: api.unknown\n    action: block\n",
		"openapi:\n  apis:\n    - {host: 127.0.0.1}\nroutes:\n  \"127.0.0.1\": {upstream: "+site.URL+"}\n")
	h.askFor("GET", "/api/items", agentHeaders) // loads the document
	for i := 0; ; i++ {
		if st := h.srv.APIs.Status(); len(st) == 1 && st[0].Loaded {
			break
		}
		if i == 400 {
			t.Fatalf("the API document did not load: %+v", h.srv.APIs.Status())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if resp, _, ev := h.askFor("GET", "/api/staff/notes", agentHeaders); resp.StatusCode != 403 {
		t.Fatalf("the page itself: %d %+v", resp.StatusCode, ev.Decision)
	}
	if !h.srv.crawlRefused("127.0.0.1", "/api/staff/notes") {
		t.Error("the crawl reads a page the API check refuses")
	}
	svc := &agentsearch.Service{Dir: t.TempDir(), Get: h.srv.CrawlGet}
	svc.Configure([]string{"127.0.0.1"}, agentsearch.Options{Every: time.Millisecond}, time.Hour, "http")
	h.srv.AgentSearch = svc
	svc.Refresh(context.Background())
	resp, body, ev := h.askFor("GET", agentsearch.Path+"?q=wombat+ledger", agentHeaders)
	if resp.StatusCode != 200 || !strings.Contains(body, "/about") {
		t.Fatalf("search: %d %q", resp.StatusCode, body)
	}
	if strings.Contains(body, "9137") || strings.Contains(body, "/api/staff/notes") {
		t.Errorf("the search hands out a page the API check refuses: %q", body)
	}
	// The probe alone, for an index that holds the page all the same.
	ix := agentsearch.Build([]agentsearch.Chunk{{URL: "http://127.0.0.1/api/staff/notes", Text: "wombat ledger 9137"}})
	rc := &reqCtx{req: &ev.Request}
	if hits := ix.SearchFor("wombat", 1, func(page string) bool { return h.srv.searchPageAllowed(rc, page) }); len(hits) != 0 {
		t.Errorf("the probe lets an asker read a page the API check refuses: %+v", hits)
	}
}
