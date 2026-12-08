package edge

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

func TestPageView(t *testing.T) {
	nav := map[string]string{"sec-fetch-dest": "document", "sec-fetch-mode": "navigate"}
	with := func(h map[string]string, kv ...string) map[string]string {
		out := map[string]string{}
		for k, v := range h {
			out[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			out[kv[i]] = kv[i+1]
		}
		return out
	}
	for _, c := range []struct {
		name        string
		method      string
		status      int
		ct          string
		allowed     bool
		headers     map[string]string
		view, visit bool
		from        string
	}{
		{"typed in", "GET", 200, "text/html", true, with(nav, "sec-fetch-site", "none"), true, true, ""},
		{"from a search", "GET", 200, "text/html", true, with(nav, "referer", "https://Search.Example:443/q?x=1"), true, true, "search.example"},
		{"a link on the site", "GET", 200, "text/html", true, with(nav, "referer", "https://app.example/other"), true, false, ""},
		{"same origin, no referer", "GET", 200, "text/html", true, with(nav, "sec-fetch-site", "same-origin"), true, false, ""},
		{"another subdomain", "GET", 200, "text/html", true, with(nav, "referer", "https://www.app.example/"), true, true, "www.app.example"},
		{"a referer naming no host", "GET", 200, "text/html", true, with(nav, "referer", "%zz"), true, true, ""},
		{"no sec-fetch, a client's word", "GET", 200, "application/xhtml+xml", true, nil, true, true, ""},
		{"a frame", "GET", 200, "text/html", true, with(nav, "sec-fetch-dest", "iframe"), false, false, ""},
		{"a fragment by fetch()", "GET", 200, "text/html", true, with(nav, "sec-fetch-dest", "empty"), false, false, ""},
		{"a prefetch", "GET", 200, "text/html", true, with(nav, "sec-purpose", "prefetch;prerender"), false, false, ""},
		{"an old prefetch", "GET", 200, "text/html", true, with(nil, "X-Moz", "Prefetch"), false, false, ""},
		{"blocked", "GET", 200, "text/html", false, nav, false, false, ""},
		{"a 404", "GET", 404, "text/html", true, nav, false, false, ""},
		{"a redirect", "GET", 302, "text/html", true, nav, false, false, ""},
		{"a page asked again, unchanged", "GET", 304, "", true, with(nav, "referer", "https://app.example/"), true, false, ""},
		{"a 304 a client did not say was a page", "GET", 304, "", true, nil, false, false, ""},
		{"a 304 of a script", "GET", 304, "", true, with(nav, "sec-fetch-dest", "script"), false, false, ""},
		{"a POST", "POST", 200, "text/html", true, nav, false, false, ""},
		{"a HEAD", "HEAD", 200, "text/html", true, nav, false, false, ""},
		{"JSON", "GET", 200, "application/json", true, nav, false, false, ""},
	} {
		h := map[string]string{}
		for k, v := range c.headers {
			h[strings.ToLower(k)] = v
		}
		r := &engine.Request{Method: c.method, Status: c.status, Headers: h}
		view, visit, from := pageView(r, c.allowed, c.ct, "app.example")
		if view != c.view || visit != c.visit || from != c.from {
			t.Errorf("%s: view %v visit %v from %q, want %v %v %q", c.name, view, visit, from, c.view, c.visit, c.from)
		}
	}
	// No host served (misdirected, relay): no page of a site.
	if view, _, _ := pageView(&engine.Request{Method: "GET", Status: 200, Headers: nav}, true, "text/html", ""); view {
		t.Error("a page view without a host")
	}
}

// The referrer kept for days is a copy, not a piece of the event's header.
func TestRefererHostCopies(t *testing.T) {
	ref := "https://search.example/" + strings.Repeat("q", 4096)
	got := refererHost(ref)
	if got != "search.example" {
		t.Fatalf("host %q", got)
	}
	start, end := uintptr(unsafe.Pointer(unsafe.StringData(ref))), uintptr(unsafe.Pointer(unsafe.StringData(ref)))+uintptr(len(ref))
	if p := uintptr(unsafe.Pointer(unsafe.StringData(got))); p >= start && p < end {
		t.Error("the host points into the Referer")
	}
}

// A page view is read from the event, so one another worker let through
// counts the same.
func TestObservationPageView(t *testing.T) {
	ev := events.Event{
		Request: engine.Request{Method: "GET", Host: "app.example", Status: 200,
			Headers: map[string]string{"referer": "https://news.example/a", "sec-fetch-dest": "document"}},
		Decision:    engine.Decision{Action: engine.ActionAllow},
		ContentType: "text/html",
	}
	if o := Observation(&ev); !o.PageView || !o.Visit || o.Referrer != "news.example" {
		t.Errorf("observation: view %v visit %v from %q", o.PageView, o.Visit, o.Referrer)
	}
	ev.Decision.Action = engine.ActionChallenge // the waiting room's page, a challenge
	if o := Observation(&ev); o.PageView {
		t.Error("a challenge counted as a page view")
	}
}

// An observation names its endpoint when the upstream (or the cache)
// answered: its method and its path's route.
func TestObservationEndpoint(t *testing.T) {
	ev := events.Event{
		Request:  engine.Request{Method: "GET", Host: "app.example", Path: "/api/items/12345", Status: 200},
		Decision: engine.Decision{Action: engine.ActionAllow},
	}
	if o := Observation(&ev); o.Route != "" || o.Method != "" {
		t.Errorf("tempeh's own answer: %q %q", o.Method, o.Route)
	}
	ev.Upstream.MS, ev.Upstream.Status = 12, 201
	if o := Observation(&ev); o.Method != "GET" || o.Route != "/api/items/:id" || o.UpstreamStatus != 201 {
		t.Errorf("upstream's answer: %q %q %d", o.Method, o.Route, o.UpstreamStatus)
	}
	ev.Request.Route = "/api/items/:id" // priced on arrival: taken as it is
	ev.Request.Path = "/elsewhere"
	if o := Observation(&ev); o.Route != "/api/items/:id" {
		t.Errorf("priced route: %q", o.Route)
	}
}
