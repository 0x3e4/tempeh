package edge

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// apiDocument is what the test upstream serves at /api/openapi.json, the
// way FastAPI does below a root path.
const apiDocument = `{
  "openapi": "3.1.0",
  "info": {"title": "Shop", "version": "1.0"},
  "servers": [{"url": "/api"}],
  "paths": {
    "/items": {
      "get": {"operationId": "list_items", "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "maximum": 100}}]},
      "post": {"operationId": "create_item", "requestBody": {"required": true, "content": {"application/json": {"schema": {
        "type": "object", "required": ["name"], "additionalProperties": false,
        "properties": {"name": {"type": "string", "maxLength": 200000}, "note": {"type": "string"}}
      }}}}}
    }
  }
}`

func apiHarness(t *testing.T, rule string) *harness {
	t.Helper()
	extra := "openapi:\n  apis:\n    - {host: 127.0.0.1, max_body: 256K}\n"
	if rule != "" {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "api.yaml"), []byte(rule), 0o644); err != nil {
			t.Fatal(err)
		}
		extra += "policies: [../../policies, " + dir + "]\n"
	}
	h := newHarness(t, extra)
	h.get("/api/items", map[string]string{"User-Agent": "python-httpx/0.28.1"}) // asks for the document
	for range 200 {
		if st := h.srv.APIs.Status(); len(st) == 1 && st[0].Loaded {
			return h
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("document not loaded: %+v", h.srv.APIs.Status())
	return nil
}

func (h *harness) apiPost(path, body string, hdr map[string]string) (*http.Response, events.Event) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.front.URL+path, strings.NewReader(body))
	req.Header.Set("User-Agent", "python-httpx/0.28.1")
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return h.do(h.front.Client(), req)
}

func TestOpenAPI(t *testing.T) {
	h := apiHarness(t, "")
	ua := map[string]string{"User-Agent": "python-httpx/0.28.1"}
	st := h.srv.APIs.Status()[0]
	if st.From != "upstream /api/openapi.json" || st.Operations != 2 || st.Base != "/api" {
		t.Fatalf("status %+v", st)
	}

	_, ev := h.get("/api/items?limit=5", ua)
	if a := ev.Request.API; a.Name != "127.0.0.1" || a.Operation != "list_items" || a.Unknown != "" || len(a.Violations) != 0 {
		t.Fatalf("a request it describes: %+v", a)
	}
	// The default rules watch: a shadow block, the request goes through.
	resp, ev := h.get("/api/admin/users", ua)
	if resp.StatusCode != http.StatusOK || ev.Request.API.Unknown != "path" || !strings.Contains(rules(ev), "api-unknown-endpoint") ||
		ev.Decision.ShadowAction != engine.ActionBlock {
		t.Fatalf("unknown endpoint: %d %+v %+v", resp.StatusCode, ev.Request.API, ev.Decision)
	}
	_, ev = h.get("/api/items?limit=1000", ua)
	if !slices.Equal(ev.Request.API.Violations, []string{"query.limit: is more than 100"}) || !strings.Contains(rules(ev), "api-schema-violation") {
		t.Fatalf("query: %+v %s", ev.Request.API, rules(ev))
	}
	// Outside the API (its base path), and the document itself: not checked.
	for _, p := range []string{"/", "/assets/app.js", "/api/openapi.json"} {
		if _, ev = h.get(p, ua); ev.Request.API.Name != "" {
			t.Errorf("%s: checked: %+v", p, ev.Request.API)
		}
	}

	_, ev = h.apiPost("/api/items", `{"name":"Lamp"}`, nil)
	if a := ev.Request.API; a.Operation != "create_item" || len(a.Violations) != 0 || string(h.body()) != `{"name":"Lamp"}` {
		t.Fatalf("body: %+v %q", a, h.body())
	}
	_, ev = h.apiPost("/api/items", `{"name":"Lamp","is_admin":true}`, nil)
	if !slices.Equal(ev.Request.API.Violations, []string{"body.is_admin: is not a property it may have"}) {
		t.Fatalf("mass assignment: %+v", ev.Request.API)
	}
	// Compressed, the body is checked as the upstream will read it.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(`{"note":"no name"}`))
	zw.Close()
	_, ev = h.apiPost("/api/items", gz.String(), map[string]string{"Content-Encoding": "gzip"})
	if !slices.Equal(ev.Request.API.Violations, []string{"body.name: is required"}) {
		t.Fatalf("gzip: %+v", ev.Request.API)
	}
	// Larger than limits.buffer_body, within max_body: read whole, checked,
	// and all of it reaches the upstream.
	big := `{"name":"` + strings.Repeat("a", 100<<10) + `","x":1}`
	_, ev = h.apiPost("/api/items", big, nil)
	if !slices.Equal(ev.Request.API.Violations, []string{"body.x: is not a property it may have"}) || len(h.body()) != len(big) {
		t.Fatalf("large body: %+v, upstream got %d of %d", ev.Request.API, len(h.body()), len(big))
	}
	// Larger than max_body: not checked, and the rules know.
	huge := `{"name":"` + strings.Repeat("a", 300<<10) + `"}`
	_, ev = h.apiPost("/api/items", huge, nil)
	if a := ev.Request.API; !a.BodyUnchecked || len(a.Violations) != 0 || len(h.body()) != len(huge) {
		t.Fatalf("huge body: %+v, upstream got %d", a, len(h.body()))
	}
	if n := h.srv.apiBuffered.Load(); n != 0 {
		t.Errorf("%d bytes of the buffer budget still held", n)
	}
}

// Enforced, an unknown endpoint is refused before the upstream sees it.
func TestOpenAPIEnforced(t *testing.T) {
	h := apiHarness(t, "rules:\n  - id: api-only-known\n    when: api.unknown || size(api.violations) > 0\n    action: block\n")
	ua := map[string]string{"User-Agent": "python-httpx/0.28.1"}
	before := h.hits.Load()
	resp, ev := h.get("/api/../api/internal/debug", ua)
	if resp.StatusCode != http.StatusForbidden || h.hits.Load() != before || ev.Request.API.Unknown != "path" {
		t.Fatalf("unknown: %d %+v", resp.StatusCode, ev.Request.API)
	}
	resp, _ = h.apiPost("/api/items", `{"name":"Lamp","role":"admin"}`, nil)
	if resp.StatusCode != http.StatusForbidden || h.hits.Load() != before {
		t.Fatalf("violation: %d", resp.StatusCode)
	}
	if resp, _ = h.get("/api/items", ua); resp.StatusCode != http.StatusOK {
		t.Fatalf("a request it describes: %d", resp.StatusCode)
	}
}

// What clients use is learned from the upstream's answers, the endpoints
// the document lacks marked.
func TestOpenAPILearn(t *testing.T) {
	h := apiHarness(t, "")
	ua := map[string]string{"User-Agent": "python-httpx/0.28.1"}
	h.get("/api/items?limit=5", ua)
	h.apiPost("/api/items", `{"name":"Lamp"}`, nil)
	h.get("/api/internal/stats", ua) // the upstream answers it: an API the document lacks
	eps, ok := h.srv.APIs.Endpoints("127.0.0.1")
	if !ok {
		t.Fatal("no such API")
	}
	var got []string
	for _, e := range eps {
		got = append(got, fmt.Sprintf("%s %s %v", e.Method, e.Path, e.InDocument))
	}
	want := []string{"GET /internal/stats false", "GET /items true", "POST /items true"}
	if !slices.Equal(got, want) {
		t.Fatalf("learned %q, want %q", got, want)
	}
	if st := h.srv.APIs.Status()[0]; st.Undocumented != 1 {
		t.Errorf("status %+v", st)
	}
}

// A deflate body is zlib, as the body inspector reads it, else raw
// DEFLATE; one that decodes as neither is unchecked, never an empty body
// that passes the document.
func TestDecodedDeflate(t *testing.T) {
	body := []byte(`{"name":"x","role":"admin"}`)
	var z, raw bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write(body)
	zw.Close()
	fw, _ := flate.NewWriter(&raw, flate.BestCompression)
	fw.Write(body)
	fw.Close()
	for name, in := range map[string][]byte{"zlib": z.Bytes(), "raw": raw.Bytes()} {
		if out, known := decoded(in, "deflate", 1<<20); !known || !bytes.Equal(out, body) {
			t.Errorf("%s: %q %v", name, out, known)
		}
	}
	for name, c := range map[string]struct {
		data []byte
		enc  string
	}{
		"corrupt deflate": {[]byte("not deflate at all"), "deflate"},
		"corrupt gzip":    {[]byte("not gzip"), "gzip"},
		"too big":         {z.Bytes(), "deflate"},
	} {
		max := int64(1 << 20)
		if name == "too big" {
			max = 4
		}
		if out, known := decoded(c.data, c.enc, max); known {
			t.Errorf("%s: known, %q", name, out)
		}
	}
}
