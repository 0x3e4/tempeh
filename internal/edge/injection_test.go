package edge

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

const formType = "application/x-www-form-urlencoded"

// The shipped rules see an injection in a form, an upload, JSON and the
// query, in shadow; the decision names the field, and holds no value.
func TestInjectionInDecision(t *testing.T) {
	h := newHarness(t, "")
	for _, c := range []struct {
		name, ctype, body string
		sqli, xss         []string
		rule              string
	}{
		{"form", formType, "note=1'+OR+'secret-1'='secret-1'--&password=1'+OR+1=1--", []string{"note"}, nil, "sql-in-value"},
		{"upload", mpType, string(multipartBody("Content-Disposition: form-data; name=\"bio\"\r\n\r\n<script>secret-2()</script>")), nil, []string{"bio"}, "html-in-value"},
		{"json", "application/json", `{"user":{"name":"1' UNION SELECT 'secret-3',NULL--"}}`, []string{"name"}, nil, "sql-in-value"},
		{"ordinary", formType, "note=it's+5+o'clock&n=1", nil, nil, ""},
	} {
		resp, ev := h.post("", c.ctype, []byte(c.body), false)
		if resp.StatusCode != 200 || string(h.lastBody) != c.body {
			t.Errorf("%s: %d, and the upstream got %q", c.name, resp.StatusCode, h.lastBody)
		}
		if b := ev.Request.Body; !slices.Equal(b.SQLi, c.sqli) || !slices.Equal(b.XSS, c.xss) {
			t.Errorf("%s: sqli %q, xss %q", c.name, b.SQLi, b.XSS)
		}
		for _, id := range []string{"sql-in-value", "html-in-value"} {
			m := findMatch(ev, id)
			if (m != nil) != (id == c.rule) || m != nil && m.Mode != engine.ModeShadow {
				t.Errorf("%s: %s: %+v", c.name, id, m)
			}
		}
		if len(ev.Decision.Errors) > 0 {
			t.Errorf("%s: %q", c.name, ev.Decision.Errors)
		}
		if kept, _ := json.Marshal(h.srv.Events.Recent(1, nil)[0]); strings.Contains(string(kept), "secret-") {
			t.Errorf("%s: a value is kept: %s", c.name, kept)
		}
	}
	req, _ := http.NewRequest("GET", h.front.URL+"/item?id=1%27+OR+1%3D1--", nil)
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	if _, ev := h.do(h.front.Client(), req); findMatch(ev, "sql-in-value") == nil || !slices.Equal(ev.Request.QuerySQLi, []string{"id"}) {
		t.Errorf("query: %q, %+v", ev.Request.QuerySQLi, ev.Decision.Matches)
	}
}

// A small compressed list under a long key: every value would have its key
// read again, for seconds. The bound is generous, for a busy machine.
func TestInjectionCost(t *testing.T) {
	h := newHarness(t, "")
	for _, key := range []string{strings.Repeat("É", 2000) + "PASS", strings.Repeat("k", 4000)} {
		var z bytes.Buffer
		zw := gzip.NewWriter(&z)
		zw.Write([]byte(`{"` + key + `":["a"` + strings.Repeat(`,"a"`, 250_000) + "]}"))
		zw.Close()
		req, _ := http.NewRequest("POST", h.front.URL+"/upload", bytes.NewReader(z.Bytes()))
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		start := time.Now()
		h.do(h.front.Client(), req)
		if took := time.Since(start); took > time.Second {
			t.Errorf("%d bytes took %v", z.Len(), took)
		}
	}
}

// What the rules saw is what the decision says, also of a body that
// streams on after them: what comes past limits.buffer_body is not looked
// at, and the reading of the whole body later does not lose the names.
func TestInjectionWindow(t *testing.T) {
	h := newHarness(t, "limits: {buffer_body: 65536, body: {max_fields: 0}}\n")
	pad := "&pad=" + strings.Repeat("p", 200_000)
	_, ev := h.post("", formType, []byte("id=1'+OR+1=1--"+pad+"&last=x"), false)
	if b := ev.Request.Body; !slices.Equal(b.SQLi, []string{"id"}) || b.FieldCount != 3 || findMatch(ev, "sql-in-value") == nil {
		t.Errorf("before the window's end: %+v", b)
	}
	_, ev = h.post("", formType, []byte("a=1"+pad+"&id=1'+OR+1=1--"), true)
	if b := ev.Request.Body; b.SQLi != nil || b.FieldCount != 3 || findMatch(ev, "sql-in-value") != nil {
		t.Errorf("behind it: %+v", b)
	}
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write([]byte("id=1'+OR+1=1--"))
	rnd := rand.New(rand.NewPCG(1, 2)) // filler that stays larger than the buffer compressed
	for range 20_000 {
		fmt.Fprintf(zw, "&pad=%x", rnd.Uint64())
	}
	zw.Close()
	req, _ := http.NewRequest("POST", h.front.URL+"/upload", bytes.NewReader(z.Bytes()))
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", formType)
	req.Header.Set("Content-Encoding", "gzip")
	if _, ev = h.do(h.front.Client(), req); !slices.Equal(ev.Request.Body.SQLi, []string{"id"}) {
		t.Errorf("compressed: %+v", ev.Request.Body)
	}
}

// Without a rule that reads them, no value is looked at.
func TestInjectionUnread(t *testing.T) {
	dir := filepath.ToSlash(t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte("rules:\n  - {id: forms, when: 'body.type == \"form\"', score: 1}\n  - {id: off, when: 'body.sqli.size() > 0', score: 1, mode: off}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "policies: ["+dir+"]\n")
	if _, ev := h.post("", formType, []byte("id=1'+OR+1=1--"), false); ev.Request.Body.SQLi != nil || findMatch(ev, "forms") == nil {
		t.Errorf("%+v", ev.Request.Body)
	}
}

// A search for SQL is judged as one, and the pages it finds as themselves.
func TestInjectionInSearch(t *testing.T) {
	dir := filepath.ToSlash(t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte("rules:\n  - {id: sql, when: 'req.sqli.size() > 0', action: block}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "policies: ["+dir+"]\n")
	req := &engine.Request{Method: "GET", Host: "shop.example.com", Path: "/search", Query: "q=1'+OR+1=1--", ClientIP: "203.0.113.9", Headers: map[string]string{}}
	if d := h.srv.Engine.Rules().Evaluate(req); d.Action != engine.ActionBlock {
		t.Fatalf("the search itself: %+v", d)
	}
	rc := &reqCtx{req: req}
	if !h.srv.searchPageAllowed(rc, "/article") {
		t.Error("a page is judged by the search's query")
	}
	if h.srv.searchPageAllowed(rc, "/article?id=1'+OR+1=1--") {
		t.Error("a page's own query is not looked at")
	}
}
