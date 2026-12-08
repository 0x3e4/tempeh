package edge

import (
	"bufio"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
)

// stalled is a body whose client stops sending for a while without an
// error, within its read timeout: a route whose timeout.read is longer
// than its timeout.response.
type stalled struct {
	head  io.Reader
	pause time.Duration
	done  bool
}

func (s *stalled) Read(p []byte) (int, error) {
	if n, err := s.head.Read(p); n > 0 || err != io.EOF {
		return n, err
	}
	if !s.done {
		s.done = true
		time.Sleep(s.pause)
	}
	return 0, io.EOF
}

// Regression: a client that stalled its body past timeout.response marked
// every healthy address down; the wait for headers starts at the body's end.
func TestStalledBodyKeepsAddresses(t *testing.T) {
	h := newHarness(t, "limits: {buffer_body: 1024}\n")
	a, b := countedServer(t), countedServer(t)
	u, err := h.srv.newUpstream(addrs(a.URL, b.URL), config.Health{}, "", false, config.TLSVerifyFull, false, false,
		config.Timeouts{Response: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	h.srv.upstream = u
	pad := "pad=" + strings.Repeat("p", 4000)
	for range 2 { // one per address
		req := httptest.NewRequest("POST", "http://shop.example.com/upload",
			&stalled{head: strings.NewReader(pad), pause: 1500 * time.Millisecond})
		for k, v := range aBrowser {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.srv.ServeHTTP(rec, req)
		t.Logf("status %d", rec.Code)
	}
	for _, st := range h.srv.UpstreamTargets() {
		if !st.Up {
			t.Errorf("healthy address %s left out by a client's stalled body: %q", st.URL, st.Why)
		}
	}
}

// The same end to end over HTTP/1.1, with the README's own upload route
// (timeout.read longer than the backend's timeout.response).
func TestStalledUploadKeepsAddresses(t *testing.T) {
	a, b := countedServer(t), countedServer(t)
	h := newHarness(t, `limits: {buffer_body: 1024}
backends:
  app: {upstream: [`+a.URL+`, `+b.URL+`], timeout: {response: 1s}}
routes:
  shop.example.com:
    - {name: uploads, path: /upload, backend: app, timeout: {read: 30s}}
    - {name: app, backend: app}
`)
	for range 2 {
		c, err := net.Dial("tcp", strings.TrimPrefix(h.front.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "POST /upload HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: "+browserUA+
			"\r\nAccept-Language: en\r\nContent-Type: text/plain\r\nContent-Length: 4000\r\nConnection: close\r\n\r\n"+
			strings.Repeat("x", 2000))
		time.Sleep(1500 * time.Millisecond)
		io.WriteString(c, strings.Repeat("y", 2000)) // the rest, well inside timeout.read
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, _ := bufio.NewReader(c).ReadString('\n')
		if !strings.Contains(line, " 200 ") {
			t.Errorf("a slow upload within timeout.read: %q", strings.TrimSpace(line))
		}
		c.Close()
	}
	t.Logf("hits a %d b %d", a.hits.Load(), b.hits.Load())
	for _, ev := range h.srv.Events.Recent(3, nil) {
		t.Logf("event %v %s %s backend=%s reason=%s", ev.DurationMS, ev.Request.Method, ev.Request.Path, ev.Request.Backend, ev.Decision.Reason)
	}
	for _, ru := range h.srv.routes().routedUpstreams() {
		for _, tg := range ru.targets {
			if tg.out(time.Now().UnixNano()) {
				w := tg.why.Load()
				t.Errorf("healthy backend address %s left out by a stalled upload: %v", tg.url, *w)
			}
		}
	}
}
