package edge

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

func (h *harness) post(host, ctype string, body []byte, chunked bool) (*http.Response, events.Event) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.front.URL+"/upload", bytes.NewReader(body))
	if chunked {
		req.ContentLength = -1
	}
	if host != "" {
		req.Host = host
	}
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", ctype)
	return h.do(h.front.Client(), req)
}

const mpType = "multipart/form-data; boundary=b0und"

func multipartBody(parts ...string) []byte {
	return []byte("--b0und\r\n" + strings.Join(parts, "\r\n--b0und\r\n") + "\r\n--b0und--\r\n")
}

func findMatch(ev events.Event, rule string) *engine.Match {
	for _, ms := range [][]engine.Match{ev.Decision.Matches, ev.ResponseMatches} {
		for i := range ms {
			if ms[i].Rule == rule {
				return &ms[i]
			}
		}
	}
	return nil
}

func TestBodyLimitInBufferedPart(t *testing.T) {
	h := newHarness(t, "")
	ok := multipartBody(`Content-Disposition: form-data; name="title"`+"\r\n\r\nhi",
		`Content-Disposition: form-data; name="file"; filename="a.txt"`+"\r\nContent-Type: text/plain\r\n\r\ndata")
	resp, ev := h.post("", mpType, ok, false)
	if resp.StatusCode != 200 || !bytes.Equal(h.lastBody, ok) {
		t.Fatalf("plain upload: %d", resp.StatusCode)
	}
	if b := ev.Request.Body; b.Type != "multipart" || b.FieldCount != 2 || b.Files != 1 || !b.Complete {
		t.Fatalf("body info %+v", b)
	}

	hits := h.hits.Load()
	bad := multipartBody(`Content-Disposition: form-data; name="PHP_SESSION_UPLOAD_PROGRESS"`+"\r\n\r\nx",
		`Content-Disposition: form-data; name="f"; filename="a"`+"\r\n\r\ndata")
	resp, ev = h.post("", mpType, bad, true)
	m := findMatch(ev, "limits.body.deny_fields")
	if resp.StatusCode != 403 || ev.Decision.Action != engine.ActionBlock || m == nil || m.Mode != engine.ModeEnforce {
		t.Fatalf("status %d, decision %+v", resp.StatusCode, ev.Decision)
	}
	if h.hits.Load() != hits {
		t.Error("the request reached the upstream")
	}
}

// A violation deep in a streamed body ends the upstream request before the
// offending part is sent.
func TestBodyLimitWhileStreaming(t *testing.T) {
	h := newHarness(t, "limits: {buffer_body: 1024}\n")
	pad := `Content-Disposition: form-data; name="pad"` + "\r\n\r\n" + strings.Repeat("p", 200_000)
	evil := `Content-Disposition: form-data; name="x"` + "\r\nX-Evil: 1\r\nX-Evil: 2\r\nX-Evil: 3\r\nX-Evil: 4\r\nX-Evil: 5\r\nX-Evil: 6\r\nX-Evil: 7\r\nX-Evil: 8\r\nX-Evil: 9\r\n\r\nv"
	for _, chunked := range []bool{false, true} {
		h.setBody(nil)
		resp, ev := h.post("", mpType, multipartBody(pad, evil), chunked)
		if resp.StatusCode != 403 || ev.Decision.Action != engine.ActionBlock || findMatch(ev, "limits.body.max_part_headers") == nil {
			t.Fatalf("chunked %v: status %d, decision %+v", chunked, resp.StatusCode, ev.Decision)
		}
		// The upstream handler finishes on its own once the connection is cut.
		var got []byte
		for deadline := time.Now().Add(2 * time.Second); got == nil && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			got = h.body()
		}
		if got == nil || bytes.Contains(got, []byte("X-Evil: 9")) {
			t.Errorf("chunked %v: the upstream received the offending part (%d bytes)", chunked, len(got))
		}
		if ev.Request.Body.PartHeaders != 9 || ev.Request.Body.Complete {
			t.Errorf("chunked %v: body info %+v", chunked, ev.Request.Body)
		}
	}
}

func TestBodyLimitModes(t *testing.T) {
	h := newHarness(t, `limits:
  body:
    mode: shadow
    max_depth: 3
    hosts:
      strict.example.com: {mode: enforce}
      "*.files.example.com": {mode: enforce, max_depth: 0}
`)
	form := []byte("a[b][c][d][e]=1&x=2")
	resp, ev := h.post("", "application/x-www-form-urlencoded", form, false)
	m := findMatch(ev, "limits.body.max_depth")
	if resp.StatusCode != 200 || ev.Decision.Action != engine.ActionAllow || ev.Decision.ShadowAction != engine.ActionBlock ||
		m == nil || m.Mode != engine.ModeShadow {
		t.Fatalf("shadow: status %d, decision %+v", resp.StatusCode, ev.Decision)
	}
	if resp, _ := h.post("strict.example.com", "application/x-www-form-urlencoded", form, false); resp.StatusCode != 403 {
		t.Errorf("strict host: status %d", resp.StatusCode)
	}
	resp, ev = h.post("up.files.example.com", "application/x-www-form-urlencoded", form, false)
	if resp.StatusCode != 200 || findMatch(ev, "limits.body.max_depth") != nil || ev.Request.Body.Depth != 4 {
		t.Errorf("files host: status %d, decision %+v", resp.StatusCode, ev.Decision)
	}
}

func TestSessionCookieLeakWithheld(t *testing.T) {
	h := newHarness(t, "")
	for _, c := range []struct {
		set  string
		want int
	}{
		{"PHPSESSID=2c4kq0t1fbrb8v5bmb2qq0ep0h; path=/; HttpOnly", 200},
		{"PHPSESSID=deleted; expires=Thu, 01 Jan 1970 00:00:01 GMT", 200},
		{"other=%00%01%02", 200},
		{"PHPSESSID=%90%1f%7c%41%41%41%41%00%00%00%00; path=/", 502},
		{"PHPSESSID=2c4kq0t1fbrb8v5bmb2qq0ep0h", 403}, // the client is blocked from now on
	} {
		resp, ev := h.get("/cookie?set="+url.QueryEscape(c.set), browserHeaders)
		if resp.StatusCode != c.want {
			t.Errorf("%.40s: status %d, want %d", c.set, resp.StatusCode, c.want)
		}
		if resp.Header.Get("Alt-Svc") != "" {
			t.Errorf("the upstream's Alt-Svc reached the client: %q", resp.Header.Get("Alt-Svc"))
		}
		withheld := findMatch(ev, "limits.session_cookies") != nil
		if withheld != (c.want == 502) || (withheld && resp.Header.Get("Set-Cookie") != "") {
			t.Errorf("%.40s: withheld %v, Set-Cookie %q", c.set, withheld, resp.Header.Get("Set-Cookie"))
		}
		// The upstream answered 200 all the same: its status is kept apart
		// from tempeh's 502, for the stats.
		if withheld && (ev.Upstream.Status != 200 || ev.Upstream.MS <= 0) {
			t.Errorf("withheld: upstream %+v", ev.Upstream)
		}
	}
	if s, _ := h.srv.Tracker.Lookup(netip.MustParseAddr("127.0.0.1")); s.Penalty < 80 {
		t.Errorf("penalty after the leak: %.0f", s.Penalty)
	}
	if sessionID(strings.Repeat("a", 257)) || !sessionID("") || !sessionID("a,b-C9") || sessionID("a.b") {
		t.Error("sessionID")
	}
}

// HTTP/2 bodies go through the same inspection: a stream has no
// Content-Length to rely on, and is cut off all the same.
func TestBodyLimitsOverHTTP2(t *testing.T) {
	// The Go client looks like neither a browser nor a known tool: no score.
	h := newHarness(t, "limits: {buffer_body: 1024}\nthresholds: {tarpit: 500, block: 1000}\n")
	ts := httptest.NewUnstartedServer(h.srv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ts.Listener = captureListener{Listener: ln}
	ts.Config.ConnContext = connContext
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	pad := `{"pad":"` + strings.Repeat("p", 100_000) + `",`
	for _, c := range []struct {
		body, rule string
		status     int
	}{
		{pad + `"ok":{"a":1}}`, "", 200},
		{pad + `"x":{"__proto__":{"admin":true}}}`, "limits.body.deny_fields", 403},
	} {
		req, _ := http.NewRequest("POST", ts.URL+"/api", strings.NewReader(c.body))
		req.ContentLength = -1
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, ev := h.do(ts.Client(), req)
		if resp.ProtoMajor != 2 || resp.StatusCode != c.status || (c.rule != "") != (findMatch(ev, c.rule) != nil) {
			t.Errorf("%s: HTTP/%d, status %d, decision %+v", c.rule, resp.ProtoMajor, resp.StatusCode, ev.Decision)
		}
		if ev.Request.Body.Type != "json" || ev.Request.Body.Length != -1 {
			t.Errorf("body info %+v", ev.Request.Body)
		}
	}
}
