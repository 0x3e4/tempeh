package edge

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/pagescripts"
)

// With page_scripts on, the upstream's HTML pages ask browsers to report
// what they load (sample 1: every page), beside the upstream's own policy;
// tempeh's own pages do not; the endpoint keeps this site's reports and is
// never forwarded.
func TestPageScripts(t *testing.T) {
	h := guardedHarness(t, "trusted_proxies: [127.0.0.1]\npage_scripts: {enabled: true, sample: 1, confirm: 1}\n")
	h.srv.PageScripts = pagescripts.NewStore(h.srv.cfg.PageScripts, nil, "w1")
	do := func(method, host, path, ctype, body string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, h.front.URL+path, strings.NewReader(body))
		req.Host = host
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		req.Header.Set("X-Forwarded-Proto", "https")
		resp, _ := h.do(h.front.Client(), req)
		return resp
	}
	const policy = "script-src 'none'; connect-src 'none'; report-uri /.tempeh/csp"
	if got := do("GET", "shop.example.com", "/html", "", "").Header.Values("Content-Security-Policy-Report-Only"); len(got) != 1 || got[0] != policy {
		t.Errorf("policy: %q", got)
	}
	if got := do("GET", "shop.example.com", "/html?csp=default-src+'self'", "", "").Header.Values("Content-Security-Policy-Report-Only"); len(got) != 2 || got[0] != "default-src 'self'" {
		t.Errorf("beside the upstream's: %q", got)
	}
	for name, resp := range map[string]*http.Response{
		"not HTML":            do("GET", "shop.example.com", "/", "", ""),
		"shared cache":        do("GET", "shop.example.com", "/html?cache=public,+max-age=60", "", ""),
		"tempeh's own page":   do("GET", "shop.example.com", "/guarded", "", ""),
		"tempeh's error page": do("GET", "shop.example.com", "/missing", "", ""),
	} {
		if v := resp.Header.Get("Content-Security-Policy-Report-Only"); v != "" {
			t.Errorf("%s: %q", name, v)
		}
	}

	hits := h.hits.Load()
	report := func(blocked, dir string) string {
		b, _ := json.Marshal(map[string]any{"csp-report": map[string]string{
			"document-uri": "https://shop.example.com/cart?id=1", "blocked-uri": blocked, "effective-directive": dir,
		}})
		return string(b)
	}
	if resp := do("POST", "shop.example.com", pagescripts.Path, "application/csp-report", report("https://cdn.example.net/app.js", "script-src-elem")); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report: %d", resp.StatusCode)
	}
	sm := h.srv.PageScripts.Summaries(time.Now())
	if len(sm) != 1 || len(sm[0].Entries) != 1 || sm[0].Entries[0].Origin != "https://cdn.example.net" || sm[0].Entries[0].State != pagescripts.Learned {
		t.Errorf("kept %+v", sm)
	}
	for name, c := range map[string]struct {
		method, ctype, body string
		status              int
	}{
		"another media type": {"POST", "text/plain", report("inline", "script-src-elem"), http.StatusUnsupportedMediaType},
		"a GET":              {"GET", "", "", http.StatusMethodNotAllowed},
		"not a report":       {"POST", "application/csp-report", "[]", http.StatusBadRequest},
		"too big":            {"POST", "application/csp-report", strings.Repeat(" ", pagescripts.MaxBody+1), http.StatusRequestEntityTooLarge},
	} {
		if resp := do(c.method, "shop.example.com", pagescripts.Path, c.ctype, c.body); resp.StatusCode != c.status {
			t.Errorf("%s: %d, want %d", name, resp.StatusCode, c.status)
		}
	}
	// Another site's report, sent here, is not kept, and told 204 as well.
	if resp := do("POST", "blog.example.com", pagescripts.Path, "application/csp-report", report("https://x.example.net/", "connect-src")); resp.StatusCode != http.StatusNoContent {
		t.Errorf("another site's: %d", resp.StatusCode)
	}
	if n := len(h.srv.PageScripts.Summaries(time.Now())); n != 1 {
		t.Errorf("%d hosts", n)
	}
	if h.hits.Load() != hits {
		t.Error("the reports' endpoint reached the upstream")
	}

	// With page_scripts off: no policy, and the endpoint is still tempeh's.
	off := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	off.srv.PageScripts = pagescripts.NewStore(off.srv.cfg.PageScripts, nil, "w1")
	req, _ := http.NewRequest("GET", off.front.URL+"/html", nil)
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	if resp, _ := off.do(off.front.Client(), req); resp.Header.Get("Content-Security-Policy-Report-Only") != "" {
		t.Error("off: a policy")
	}
	hits = off.hits.Load()
	req, _ = http.NewRequest("POST", off.front.URL+pagescripts.Path, strings.NewReader(report("inline", "script-src-elem")))
	req.Header.Set("Content-Type", "application/csp-report")
	if resp, _ := off.do(off.front.Client(), req); resp.StatusCode != http.StatusNotFound || off.hits.Load() != hits {
		t.Errorf("off: %d, forwarded %v", resp.StatusCode, off.hits.Load() != hits)
	}
}

// features.page_scripts off: no policy on pages, and a report is not
// taken, whoever sends it.
func TestPageScriptsTurnedOff(t *testing.T) {
	h := guardedHarness(t, "trusted_proxies: [127.0.0.1]\npage_scripts: {enabled: true, sample: 1, confirm: 1}\nfeatures: {page_scripts: false}\n")
	h.srv.PageScripts = pagescripts.NewStore(h.srv.cfg.PageScripts, nil, "w1")
	do := func(method, path, ctype, body string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, h.front.URL+path, strings.NewReader(body))
		req.Host = "shop.example.com"
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		req.Header.Set("X-Forwarded-Proto", "https")
		resp, _ := h.do(h.front.Client(), req)
		return resp
	}
	if got := do("GET", "/html", "", "").Header.Values("Content-Security-Policy-Report-Only"); len(got) != 0 {
		t.Errorf("policy while off: %q", got)
	}
	report := `{"csp-report":{"document-uri":"https://shop.example.com/cart","blocked-uri":"https://cdn.example.net/app.js","effective-directive":"script-src-elem"}}`
	if resp := do("POST", pagescripts.Path, "application/csp-report", report); resp.StatusCode == http.StatusNoContent {
		t.Errorf("report taken while off: %d", resp.StatusCode)
	}
	if n := h.srv.PageScripts.Accepted.Load(); n != 0 {
		t.Errorf("accepted: %d", n)
	}
}
