package edge

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/nel"
)

// With nel on, HTML pages over HTTPS ask browsers to report what fails,
// to tempeh's own endpoint on the same origin; the endpoint takes this
// site's reports and is never forwarded.
func TestNEL(t *testing.T) {
	h := guardedHarness(t, "trusted_proxies: [127.0.0.1]\nnel: {enabled: true, max_age: 1h}\n")
	h.srv.NEL = nel.NewStore(nil)
	do := func(method, host, path, ctype, body string, https bool) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, h.front.URL+path, strings.NewReader(body))
		req.Host = host
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		if https {
			req.Header.Set("X-Forwarded-Proto", "https")
		}
		resp, _ := h.do(h.front.Client(), req)
		return resp
	}
	resp := do("GET", "shop.example.com", "/html", "", "", true)
	if resp.Header.Get("NEL") != `{"report_to":"tempeh-nel","max_age":3600,"failure_fraction":1,"success_fraction":0}` ||
		resp.Header.Get("Report-To") != `{"group":"tempeh-nel","max_age":3600,"endpoints":[{"url":"https://shop.example.com/.tempeh/reports"}]}` {
		t.Errorf("policy: %q %q", resp.Header.Get("NEL"), resp.Header.Get("Report-To"))
	}
	if resp := do("GET", "shop.example.com", "/guarded", "", "", true); resp.StatusCode != 403 || resp.Header.Get("NEL") == "" {
		t.Errorf("the challenge: %d %q", resp.StatusCode, resp.Header.Get("NEL"))
	}
	for name, resp := range map[string]*http.Response{
		"plain HTTP":         do("GET", "shop.example.com", "/html", "", "", false),
		"not HTML":           do("GET", "shop.example.com", "/", "", "", true),
		"the upstream's own": do("GET", "shop.example.com", "/html?nel=mine", "", "", true),
	} {
		if resp.Header.Get("Report-To") != "" || name != "the upstream's own" && resp.Header.Get("NEL") != "" {
			t.Errorf("%s: %q %q", name, resp.Header.Get("NEL"), resp.Header.Get("Report-To"))
		}
	}

	hits := h.hits.Load()
	report := `[{"age":10,"type":"network-error","url":"https://shop.example.com/cart?token=abc","body":{"type":"tcp.reset","phase":"connection","elapsed_time":40}}]`
	if resp := do("POST", "shop.example.com", nel.Path, "application/reports+json", report, true); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("reports: %d", resp.StatusCode)
	}
	got := h.srv.NEL.Latest(context.Background())
	if len(got) != 1 || got[0].Type != "tcp.reset" || got[0].URL != "/cart?token=[redacted]" || got[0].Client != "127.0.0.1" {
		t.Errorf("kept %+v", got)
	}
	for name, c := range map[string]struct {
		method, host, ctype string
		https               bool
		status              int
	}{
		"another media type": {"POST", "shop.example.com", "application/json", true, http.StatusUnsupportedMediaType},
		"a GET":              {"GET", "shop.example.com", "", true, http.StatusMethodNotAllowed},
		"plain HTTP":         {"POST", "shop.example.com", "application/reports+json", false, http.StatusNotFound},
	} {
		if resp := do(c.method, c.host, nel.Path, c.ctype, report, c.https); resp.StatusCode != c.status {
			t.Errorf("%s: %d, want %d", name, resp.StatusCode, c.status)
		}
	}
	// Another site's report, sent here, is not kept.
	do("POST", "blog.example.com", nel.Path, "application/reports+json", report, true)
	if len(h.srv.NEL.Latest(context.Background())) != 1 {
		t.Error("another site's report kept")
	}
	if h.hits.Load() != hits {
		t.Error("the reports' endpoint reached the upstream")
	}

	// With nel off: no policy, and the endpoint is still tempeh's.
	off := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	off.srv.NEL = nel.NewStore(nil)
	req, _ := http.NewRequest("GET", off.front.URL+"/html", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	if resp, _ := off.do(off.front.Client(), req); resp.Header.Get("NEL") != "" {
		t.Errorf("off: %q", resp.Header.Get("NEL"))
	}
	hits = off.hits.Load()
	req, _ = http.NewRequest("POST", off.front.URL+nel.Path, strings.NewReader(report))
	req.Header.Set("Content-Type", "application/reports+json")
	req.Header.Set("X-Forwarded-Proto", "https")
	if resp, _ := off.do(off.front.Client(), req); resp.StatusCode != http.StatusNotFound || off.hits.Load() != hits {
		t.Errorf("off: %d, forwarded %v", resp.StatusCode, off.hits.Load() != hits)
	}
}
