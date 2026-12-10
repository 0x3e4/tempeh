package edge

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/events"
)

// askFor sends a request with headers and returns the answer, its body and the
// decision recorded.
func (h *harness) askFor(method, path string, hdr map[string]string) (*http.Response, string, events.Event) {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.front.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := h.front.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	evs := h.srv.Events.Recent(1, nil)
	if len(evs) == 0 {
		h.t.Fatal("no event recorded")
	}
	return resp, string(b), evs[0]
}

var agentHeaders = map[string]string{"User-Agent": "curl/8.11.1", "Accept": "text/markdown, text/html;q=0.9", "If-None-Match": `"a1"`}

// An agent asking for Markdown gets the page as Markdown, a browser the
// HTML; both say the page depends on Accept.
func TestMarkdownForAgents(t *testing.T) {
	h := newHarness(t, "markdown:\n  hosts: [\"*\"]\n  content_signal: \"search=yes, ai-input=yes, ai-train=no\"\n")

	resp, body, ev := h.askFor("GET", "/article", browserHeaders)
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") || !strings.Contains(body, "<nav>menu</nav>") || ev.Markdown != "" {
		t.Fatalf("browser: %v %q %q", resp.Header, body, ev.Markdown)
	}
	if !strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Accept") {
		t.Fatalf("a page of a host that serves Markdown without Vary: Accept: %v", resp.Header)
	}
	if h.lastHdr.Get("Accept") != "text/html" {
		t.Fatalf("the browser's Accept changed: %q", h.lastHdr.Get("Accept"))
	}

	for _, path := range []string{"/article", "/article?gz=1"} {
		resp, body, ev = h.askFor("GET", path, agentHeaders)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/markdown; charset=utf-8" {
			t.Fatalf("%s: %d %v", path, resp.StatusCode, resp.Header)
		}
		if body != "---\ntitle: \"Article\"\n---\n\n# Hello\n\nRead [more](http://"+strings.TrimPrefix(h.front.URL, "http://")+"/more).\n" &&
			!strings.Contains(body, "# Hello\n\nRead [more](") {
			t.Fatalf("%s: %q", path, body)
		}
		if strings.Contains(body, "menu") || resp.Header.Get("ETag") != "" || resp.Header.Get("Content-Signal") != "search=yes, ai-input=yes, ai-train=no" ||
			resp.Header.Get("X-Markdown-Tokens") == "" || ev.Markdown != "converted" {
			t.Fatalf("%s: %v %q %q", path, resp.Header, body, ev.Markdown)
		}
		// The upstream was asked for the whole page, as HTML or Markdown.
		if got := h.lastHdr.Get("Accept"); got != "text/markdown, text/html;q=0.9, */*;q=0.1" || h.lastHdr.Get("If-None-Match") != "" ||
			h.lastHdr.Get("Accept-Encoding") != "gzip" {
			t.Fatalf("%s: upstream asked %v", path, h.lastHdr)
		}
	}

	// The upstream's own Markdown is passed on.
	resp, body, ev = h.askFor("GET", "/article?native=1", agentHeaders)
	if body != "# Native\n" || ev.Markdown != "native" {
		t.Fatalf("native: %q %q", body, ev.Markdown)
	}
	// Not HTML: as it is.
	_, body, ev = h.askFor("GET", "/", agentHeaders)
	if body != "hello" || ev.Markdown != "not_html" {
		t.Fatalf("not html: %q %q", body, ev.Markdown)
	}
	// HEAD asks no conversion.
	resp, _, ev = h.askFor("HEAD", "/article", agentHeaders)
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/markdown") || ev.Markdown != "" {
		t.Fatalf("head: %v %q", resp.Header, ev.Markdown)
	}

	var m bytes.Buffer
	h.srv.WriteMetrics(&m)
	for _, line := range []string{`tempeh_markdown_total{outcome="converted"} 2`, `tempeh_markdown_total{outcome="native"} 1`, `tempeh_markdown_total{outcome="not_html"} 1`} {
		if !strings.Contains(m.String(), line) {
			t.Errorf("metrics lack %s", line)
		}
	}
}

// Off by default, and only on the hosts named; what the rules refuse is
// refused in any form.
func TestMarkdownScope(t *testing.T) {
	h := newHarness(t, "")
	resp, body, ev := h.askFor("GET", "/article", agentHeaders)
	if !strings.Contains(body, "<nav>menu</nav>") || ev.Markdown != "" || strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Accept") {
		t.Fatalf("off: %v %q", resp.Header, body)
	}
	h = newHarness(t, "markdown:\n  hosts: [docs.example.com]\n")
	if _, body, _ = h.askFor("GET", "/article", agentHeaders); !strings.Contains(body, "<nav>") {
		t.Fatal("converted on a host not named")
	}
	h = newHarness(t, "markdown:\n  hosts: [\"*\"]\n")
	hdr := map[string]string{"User-Agent": "sqlmap/1.8", "Accept": "text/markdown"}
	resp, body, ev = h.askFor("GET", "/article", hdr)
	if resp.StatusCode != http.StatusForbidden || ev.Markdown != "" || strings.Contains(body, "# Hello") {
		t.Fatalf("a refused request: %d %q %q", resp.StatusCode, body, ev.Markdown)
	}
}

// features.markdown off: an agent gets the page as it is, nothing says
// it depends on Accept; on again, it gets Markdown.
func TestMarkdownTurnedOff(t *testing.T) {
	h := newHarness(t, "markdown:\n  hosts: [\"*\"]\nfeatures: {markdown: false}\n")
	resp, body, ev := h.askFor("GET", "/article", agentHeaders)
	if !strings.Contains(body, "<nav>menu</nav>") || ev.Markdown != "" || strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Accept") {
		t.Fatalf("off: %v %q %q", resp.Header, body, ev.Markdown)
	}
	on := true
	cfg := *h.srv.cfg
	cfg.Features.Markdown = &on
	h.srv.SetLimits(&cfg)
	if resp, _, _ := h.askFor("GET", "/article", agentHeaders); resp.Header.Get("Content-Type") != "text/markdown; charset=utf-8" {
		t.Errorf("on again: %v", resp.Header)
	}
}
