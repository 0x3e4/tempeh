package edge

import (
	"context"
	"net/http"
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
