package edge

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// ask sends what a reverse proxy sends to path for a request to uri.
func (h *harness) ask(path, method, uri string, hdr map[string]string, cookies ...*http.Cookie) (*http.Response, string) {
	h.t.Helper()
	req, _ := http.NewRequest("GET", h.front.URL+path, nil)
	req.Header.Set("X-Forwarded-Method", method)
	req.Header.Set("X-Forwarded-Uri", uri)
	req.Header.Set("X-Forwarded-Host", "shop.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := h.front.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func (h *harness) last() events.Event {
	h.t.Helper()
	return h.srv.Events.Recent(1, nil)[0]
}

func TestAuthRequests(t *testing.T) {
	h := guardedHarness(t, "challenge: {difficulty: 8}\nauth: {enabled: true}\ntrusted_proxies: [127.0.0.1]\n")

	// Let through: 200 with what the upstream would have been told, and
	// the event is the request asked about.
	resp, _ := h.ask(AuthPath, "GET", "/shop?q=1", browserHeaders)
	ev := h.last()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Tempeh-Request-Id") != ev.Request.ID ||
		resp.Header.Get(pageTicketHeader) != "" || resp.Header.Get("X-Tempeh-Category") == "" {
		t.Fatalf("allowed: %d %v", resp.StatusCode, resp.Header)
	}
	if r := ev.Request; r.Method != "GET" || r.Path != "/shop" || r.Query != "q=1" || r.Host != "shop.example.com" ||
		r.ClientIP != "203.0.113.7" || r.Scheme != "https" || r.Headers["x-forwarded-uri"] != "" || ev.Decision.Action != engine.ActionAllow {
		t.Fatalf("event: %+v %+v", r, ev.Decision)
	}
	if h.hits.Load() != 0 {
		t.Fatal("a question reached the upstream")
	}

	// Challenged: 403 with the page, and a ticket to fetch it again.
	resp, body := h.ask(AuthPath, "GET", "/guarded/a", browserHeaders)
	ticket, id := resp.Header.Get(pageTicketHeader), h.last().Request.ID
	if resp.StatusCode != http.StatusForbidden || !tokenAttr.MatchString(body) || ticket == "" {
		t.Fatalf("challenged: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	resp, body = h.ask(PagePath, "GET", "/guarded/a", map[string]string{"User-Agent": browserUA, "Accept": "text/html",
		"Accept-Language": "de", pageTicketHeader: ticket})
	m := tokenAttr.FindStringSubmatch(body)
	if resp.StatusCode != http.StatusForbidden || m == nil || !strings.Contains(body, "<code>"+id+"</code>") ||
		!strings.Contains(body, "<h1>Browser wird geprüft</h1>") || h.last().Request.ID != id {
		t.Fatalf("challenge page: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}

	// The answer comes to tempeh directly, through the proxy, and clears
	// the questions after it.
	form := url.Values{"token": {m[1]}, "nonce": {proof(m[1], tokenBits(m[1]), true)}, "checks": {cleanChecks(browserUA, "")}}
	req, _ := http.NewRequest("POST", h.front.URL+ChallengePath, strings.NewReader(form.Encode()))
	req.Host = "shop.example.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	resp, _ = h.do(h.front.Client(), req)
	var clearance *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == clearanceCookie {
			clearance = c
		}
	}
	if resp.StatusCode != http.StatusNoContent || clearance == nil {
		t.Fatalf("answer: %d %v", resp.StatusCode, resp.Header)
	}
	if resp, _ := h.ask(AuthPath, "GET", "/guarded/a", browserHeaders, clearance); resp.StatusCode != http.StatusOK {
		t.Fatalf("cleared: %d %+v", resp.StatusCode, h.last().Decision)
	}

	// Blocked: the blocked page, with the refused request's reference.
	resp, _ = h.ask(AuthPath, "GET", "/.env", browserHeaders)
	ticket, id = resp.Header.Get(pageTicketHeader), h.last().Request.ID
	if resp.StatusCode != http.StatusForbidden || ticket == "" || h.last().Decision.Action != engine.ActionBlock {
		t.Fatalf("blocked: %d %v %+v", resp.StatusCode, resp.Header, h.last().Decision)
	}
	resp, body = h.ask(PagePath, "GET", "/.env", map[string]string{"User-Agent": browserUA, "Accept": "text/html", pageTicketHeader: ticket})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "<h1>Request blocked</h1>") || !strings.Contains(body, "<code>"+id+"</code>") {
		t.Fatalf("blocked page: %d\n%s", resp.StatusCode, body)
	}

	// A forged ticket, a question without the request, tempeh's own paths.
	n := len(h.srv.Events.Recent(100, nil))
	if resp, _ := h.ask(PagePath, "GET", "/", map[string]string{pageTicketHeader: ticket[:len(ticket)-3] + "AAA"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forged ticket: %d", resp.StatusCode)
	}
	if resp, _ := h.ask(AuthPath, "GET", "", nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("no uri: %d", resp.StatusCode)
	}
	if resp, _ := h.ask(AuthPath, "G E T", "/", nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad method: %d", resp.StatusCode)
	}
	if resp, _ := h.ask(AuthPath, "POST", ChallengePath, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("own path: %d", resp.StatusCode)
	}
	if got := len(h.srv.Events.Recent(100, nil)); got != n {
		t.Fatalf("%d events for questions that were not requests", got-n)
	}
}

// Only the challenge's own answers pass unjudged: its path, as an answer
// has it. A proxy resolves dot
// segments before it routes, so "/.tempeh/../admin" reaches the app as
// /admin and must be judged like it.
func TestAuthOwnPathsExact(t *testing.T) {
	h := newHarness(t, "auth: {enabled: true}\ntrusted_proxies: [127.0.0.1]\n")
	if _, err := h.srv.Bans.Add("ip", "203.0.113.7", "test", 0); err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{"/.tempeh/../admin", "/.tempeh/%2e%2e/admin", "/.tempeh/%2E%2E/admin?x=1",
		"/.tempeh/./../admin", "/.tempeh%2f..%2fadmin", "/.tempeh/challenge/../../admin", "/.tempeh/%63hallenge",
		"//.tempeh/challenge", "/.tempeh/auth", "/.tempeh/page",
		// Not an answer's shape: a proxy that sent /.tempeh/ to the app by
		// mistake would hand it the query unjudged.
		ChallengePath, ChallengePath + "?id=1%27--", ChallengePath + "?wait=x&to=%2F&cmd=id", ChallengePath + "?wait=x&wait=y&to=%2F"} {
		if resp, _ := h.ask(AuthPath, "GET", uri, browserHeaders); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d, want 403 for a banned client", uri, resp.StatusCode)
		}
	}
	for _, uri := range []string{ChallengePath + "?wait=x&to=%2F"} {
		if resp, _ := h.ask(AuthPath, "GET", uri, browserHeaders); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d, want 200 (judged when it gets to tempeh)", uri, resp.StatusCode)
		}
	}
}

func TestAuthOnlyForTrustedProxies(t *testing.T) {
	h := newHarness(t, "auth: {enabled: true}\ntrusted_proxies: [10.9.9.9]\n")
	if resp, body := h.ask(AuthPath, "GET", "/", browserHeaders); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "trusted_proxies") {
		t.Fatalf("untrusted: %d %q", resp.StatusCode, body)
	}
	// Without auth.enabled the paths are the site's like any other.
	h = newHarness(t, "")
	if resp, _ := h.ask(AuthPath, "GET", "/", browserHeaders); resp.StatusCode != http.StatusOK || h.hits.Load() != 1 {
		t.Fatalf("auth off: %d, %d upstream hits", resp.StatusCode, h.hits.Load())
	}
}
