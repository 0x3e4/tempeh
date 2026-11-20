package edge

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

// Regression: padding a request past a default block rule's CEL cost limit
// made the rule error and, under the default fail_open: true, be skipped.
// A cost overrun now counts as a match for a rule that decides.
// Served through the same http.Server settings as Run (64 KiB head limit).
func TestCostPaddingBlocked(t *testing.T) {
	h := newHarness(t, "")
	addr := startEdge(t, h)
	send := func(path string, hdr map[string]string) (int, int64) {
		t.Helper()
		before := h.hits.Load()
		req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, h.hits.Load() - before
	}
	last := func() (engine.Action, []string) {
		ev := h.srv.Events.Recent(1, nil)[0]
		return ev.Decision.Action, ev.Decision.Errors
	}
	cases := []struct {
		name      string
		path      string
		hdr       func(pad string) map[string]string
		padInPath bool
		pad       int
	}{
		// sensitive-files: Tomcat/Jetty/Spring drop ";params" and serve /.env
		{"sensitive-files /.env;<pad>", "/.env;", nil, true, 45000},
		// php-session-id-malformed, cookie form: a junk cookie pads the header
		{"php-session-id-malformed cookie", "/", func(p string) map[string]string {
			return map[string]string{"Cookie": "PHPSESSID=..%2f..%2fx; pad=" + p}
		}, false, 51000},
		// php-session-id-malformed, query form: padding in an unrelated cookie
		{"php-session-id-malformed query", "/?PHPSESSID=..%2f..%2fx", func(p string) map[string]string {
			return map[string]string{"Cookie": "pad=" + p}
		}, false, 51000},
	}
	for _, c := range cases {
		for _, n := range []int{0, c.pad} {
			pad := strings.Repeat("a", n)
			path, hdr := c.path, map[string]string(nil)
			if c.padInPath {
				path += pad
				if n == 0 {
					path += "x"
				}
			}
			if c.hdr != nil {
				hdr = c.hdr(pad)
			}
			status, upstream := send(path, hdr)
			action, errs := last()
			t.Logf("%s pad=%d: status %d, upstream hits %d, action %s, errors %v",
				c.name, n, status, upstream, action, errs)
			if n == 0 && status != 403 {
				t.Errorf("%s: unpadded attack not blocked (%d)", c.name, status)
			}
			if n > 0 && status == 200 && upstream == 1 {
				t.Errorf("%s: padded attack (%d bytes) reached the upstream", c.name, n)
			}
		}
	}
}
