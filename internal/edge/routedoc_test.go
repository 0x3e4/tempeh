package edge

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/openapi"
)

// docService answers tempeh's own fetches with doc at docPath and robots
// at /robots.txt, and visitors with its name.
func docService(t *testing.T, name, docPath, doc, robots string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/robots.txt" && robots != "":
			io.WriteString(w, robots)
		case r.UserAgent() == "tempeh openapi" && r.URL.Path == docPath && doc != "":
			io.WriteString(w, doc)
		case r.UserAgent() == "tempeh openapi":
			http.NotFound(w, r)
		default:
			io.WriteString(w, name)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

const docB = `{"openapi":"3.0.3","info":{"title":"web","version":"1"},"servers":[{"url":"/"}],"paths":{"/login":{"post":{"responses":{"200":{"description":"ok"}}}}}}`

// spec auto with path /api: the /api backend serves no document at the
// usual places, and the one at the root belongs to the route after it,
// another backend. It is not taken: the API stays unchecked, rather than
// judged by another API's document.
func TestAutoDocumentStaysOnItsRoute(t *testing.T) {
	a := docService(t, "a", "", "", "")
	b := docService(t, "b", "/openapi.json", docB, "")
	h := newHarness(t, `routes:
  shop.example.com:
    - {name: a, path: /api, upstream: `+a.URL+`}
    - {name: b, upstream: `+b.URL+`}
openapi:
  apis:
    - {host: shop.example.com, path: /api}
`)
	var st []openapi.Status
	for range 400 {
		h.sendAs("GET", "shop.example.com", "/api/orders", map[string]string{"User-Agent": "python-httpx/0.28.1"})
		if st = h.srv.APIs.Status(); len(st) == 1 && (st[0].Loaded || st[0].Error != "") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(st) != 1 || st[0].Loaded {
		t.Fatalf("another route's document taken: %+v", st)
	}
	_, _, ev := h.sendAs("GET", "shop.example.com", "/api/orders", map[string]string{"User-Agent": "python-httpx/0.28.1"})
	if ev.Request.Backend != "a" || ev.Request.API.Unknown != "" {
		t.Errorf("backend a's traffic: backend %s, api %+v", ev.Request.Backend, ev.Request.API)
	}
}

// Bots routed by user agent (a prerender service): robots.txt is read the
// way the crawler's own GET of it goes, not a header-less visitor's.
func TestRobotsFromTheBotsRoute(t *testing.T) {
	origin := docService(t, "origin", "", "", "User-agent: CCBot\nDisallow: /private\n")
	pre := docService(t, "prerender", "", "", "User-agent: *\nAllow: /\n")
	h := newHarness(t, `routes:
  shop.example.com:
    - {name: prerender, when: 'req.ua.contains("CCBot")', upstream: `+pre.URL+`}
    - {name: origin, upstream: `+origin.URL+`}
`)
	ccbot := map[string]string{"User-Agent": "CCBot/2.0 (https://commoncrawl.org/faq/)"}
	var ev events.Event
	for range 100 {
		_, _, ev = h.sendAs("GET", "shop.example.com", "/private/page", ccbot)
		if ev.Request.Robots != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ev.Request.Robots != "allow" {
		t.Errorf("CCBot judged by a robots.txt it is never served: %q", ev.Request.Robots)
	}
}

// An API without a path takes its document from wherever auto finds it:
// the document's base says what it covers. Behind a route that takes /api
// off, the backend's /openapi.json is found under /api/openapi.json.
func TestAutoDocumentWithoutPath(t *testing.T) {
	const doc = `{"openapi":"3.0.3","info":{"title":"api","version":"1"},"servers":[{"url":"/"}],"paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
	api := docService(t, "api", "/openapi.json", doc, "")
	web := docService(t, "web", "", "", "")
	h := newHarness(t, `routes:
  shop.example.com:
    - {path: /api, strip_prefix: true, upstream: `+api.URL+`}
    - {upstream: `+web.URL+`}
openapi:
  apis:
    - {host: shop.example.com}
`)
	var st []openapi.Status
	for range 400 {
		h.sendAs("GET", "shop.example.com", "/api/orders", map[string]string{"User-Agent": "python-httpx/0.28.1"})
		if st = h.srv.APIs.Status(); len(st) == 1 && (st[0].Loaded || st[0].Error != "") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(st) != 1 || !st[0].Loaded || st[0].Base != "/api" {
		t.Errorf("the API's document behind a stripped route: %+v", st)
	}
}
