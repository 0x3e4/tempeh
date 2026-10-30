package edge

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// fetch sends a request as a browser loading a page (navigate) or as a
// script (cors) and returns the response and its body.
func (h *harness) fetch(method, path, mode string) (*http.Response, string) {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.front.URL+path, nil)
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	req.Header.Set("Sec-Fetch-Mode", mode)
	if mode == "navigate" {
		req.Header.Set("Accept", "text/html")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	resp, err := h.front.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestErrorPagesReplaceUpstreamErrors(t *testing.T) {
	h := newHarness(t, "pages: {errors: [404, 503], hosts: {api.example.com: {errors: []}}}\n")

	resp, body := h.fetch("GET", "/status/503", "navigate")
	hdr := resp.Header
	if resp.StatusCode != 503 || !strings.Contains(body, "<h1>Seite nicht erreichbar</h1>") || strings.Contains(body, "from the app") {
		t.Fatalf("503 for a page load: %d\n%s", resp.StatusCode, body)
	}
	if hdr.Get("Retry-After") != "120" || hdr.Get("Set-Cookie") != "seen=1" {
		t.Errorf("headers the page should keep: %v", hdr)
	}
	if !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") || !strings.Contains(hdr.Get("Content-Security-Policy"), "style-src 'nonce-") ||
		hdr.Get("Cache-Control") != "no-store" || hdr.Get("X-Tempeh-Request-Id") == "" {
		t.Errorf("headers of the page: %v", hdr)
	}
	if !strings.Contains(body, "<code>"+hdr.Get("X-Tempeh-Request-Id")+"</code>") {
		t.Error("the page does not show the request id as reference")
	}

	// A script asking gets the app's answer; so does a status not listed.
	for _, c := range []struct{ path, mode string }{{"/status/503", "cors"}, {"/status/500", "navigate"}} {
		resp, body = h.fetch("GET", c.path, c.mode)
		if !strings.Contains(body, "from the app") || resp.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s (%s) was replaced: %d\n%s", c.path, c.mode, resp.StatusCode, body)
		}
	}

	// HEAD: the status and headers, no body.
	resp, body = h.fetch("HEAD", "/missing", "navigate")
	if resp.StatusCode != 404 || body != "" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Errorf("HEAD 404: %d %v %q", resp.StatusCode, resp.Header, body)
	}

	// A host that turns it off keeps the app's pages.
	req, _ := http.NewRequest("GET", h.front.URL+"/status/503", nil)
	req.Host = "api.example.com"
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	resp, err := h.front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "from the app") {
		t.Errorf("host with errors: [] got the error page:\n%s", b)
	}
}

func TestErrorPageWhenUpstreamIsDown(t *testing.T) {
	h := newHarness(t, "")
	h.upstream.Close()

	resp, body := h.fetch("GET", "/", "navigate")
	if resp.StatusCode != 502 || !strings.Contains(body, "<h1>Seite nicht erreichbar</h1>") || !strings.Contains(body, `<p class="status">502</p>`) {
		t.Errorf("page load with the upstream down: %d\n%s", resp.StatusCode, body)
	}
	resp, body = h.fetch("GET", "/", "cors")
	id := resp.Header.Get("X-Tempeh-Request-Id")
	if resp.StatusCode != 502 || body != "Bad Gateway.\nReference: "+id+"\n" {
		t.Errorf("script with the upstream down: %d %q", resp.StatusCode, body)
	}
}
