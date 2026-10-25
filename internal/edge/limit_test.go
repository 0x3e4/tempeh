package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

// startEdge serves the harness through the same http.Server settings Run
// uses, so the timeouts under test are the real ones.
func startEdge(t *testing.T, h *harness) string {
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = h.srv.httpServer()
	ts.Start()
	t.Cleanup(ts.Close)
	return ts.Listener.Addr().String()
}

// Regression: a client trickling a request body must not reach (and hold)
// an upstream connection, and must be cut off after limits.read_timeout.
func TestSlowBodyNeverReachesUpstream(t *testing.T) {
	h := newHarness(t, "limits: {read_timeout: 300ms}\n")
	addr := startEdge(t, h)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: x\r\nUser-Agent: %s\r\nAccept-Language: en\r\nContent-Length: 1000\r\n\r\nA", browserUA)
	start := time.Now()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestTimeout {
			t.Errorf("status %d, want 408", resp.StatusCode)
		}
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("slow body held the connection for %v", d)
	}
	if n := h.hits.Load(); n != 0 {
		t.Errorf("slow body reached the upstream (%d requests)", n)
	}
}

func TestBodiesArriveIntact(t *testing.T) {
	h := newHarness(t, "limits: {buffer_body: 1024}\n")
	for _, size := range []int{10, 1024, 50_000} { // buffered, at the limit, streamed
		body := bytes.Repeat([]byte("x"), size)
		for _, chunked := range []bool{false, true} {
			req, _ := http.NewRequest("POST", h.front.URL+"/form", bytes.NewReader(body))
			if chunked {
				req.ContentLength = -1 // forces chunked encoding
			}
			for k, v := range browserHeaders {
				req.Header.Set(k, v)
			}
			resp, _ := h.do(h.front.Client(), req)
			if resp.StatusCode != 200 || !bytes.Equal(h.lastBody, body) {
				t.Errorf("size %d chunked %v: status %d, upstream got %d bytes", size, chunked, resp.StatusCode, len(h.lastBody))
			}
		}
	}
}

// Regression: one client cannot hold more than max_inflight_per_client
// upstream requests.
func TestPerClientConcurrencyCap(t *testing.T) {
	h := newHarness(t, "limits: {max_inflight_per_client: 2}\n")
	done := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func() {
			req, _ := http.NewRequest("GET", h.front.URL+"/slow", nil)
			for k, v := range browserHeaders {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				done <- 0
				return
			}
			resp.Body.Close()
			done <- resp.StatusCode
		}()
	}
	for deadline := time.Now().Add(3 * time.Second); h.hits.Load() < 2; {
		if time.Now().After(deadline) {
			t.Fatal("slow requests never reached the upstream")
		}
		time.Sleep(5 * time.Millisecond)
	}
	resp, ev := h.get("/", browserHeaders)
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(ev.Decision.Reason, "concurrent") {
		t.Errorf("third request: status %d, reason %q", resp.StatusCode, ev.Decision.Reason)
	}
	close(h.hold)
	for i := 0; i < 2; i++ {
		if code := <-done; code != 200 {
			t.Errorf("held request finished with %d", code)
		}
	}
	if resp, _ := h.get("/", browserHeaders); resp.StatusCode != 200 {
		t.Errorf("after release: status %d", resp.StatusCode)
	}
	if s, _ := h.srv.Tracker.Lookup(netip.MustParseAddr("127.0.0.1")); s.Penalty != 0 {
		t.Errorf("concurrency rejections must not add reputation penalty, got %v", s.Penalty)
	}
}

// Escalation to the kernel only for direct peers whose reputation crossed
// the threshold, never for addresses learned via a proxy or for loopback.
func TestEscalation(t *testing.T) {
	h := newHarness(t, "kernel: {escalate_penalty: 100, escalate_ttl: 5m}\n")
	h.srv.Blocklist = state.NewBlocklist(10)
	attacker := netip.MustParseAddr("203.0.113.66")

	req := &engine.Request{Method: "GET", Path: "/.env", Headers: map[string]string{}}
	d := &engine.Decision{Action: engine.ActionBlock, Reason: "sensitive-files"}
	h.srv.escalate(attacker, false, 99, req, d)
	h.srv.escalate(netip.MustParseAddr("198.51.100.1"), true, 500, req, d) // via a trusted proxy
	h.srv.escalate(netip.MustParseAddr("127.0.0.1"), false, 500, req, d)
	// Private, CGNAT and ULA addresses are where undeclared load balancers
	// live: never escalated by default.
	for _, a := range []string{"10.0.0.5", "172.18.0.1", "192.168.1.10", "100.64.3.4", "fd00::1"} {
		h.srv.escalate(netip.MustParseAddr(a), false, 500, req, d)
	}
	if n := h.srv.Blocklist.Len(); n != 0 {
		t.Fatalf("escalated %d entries that must not be", n)
	}
	h.srv.escalate(attacker, false, 100, req, d)
	_, entries, _ := h.srv.Blocklist.Snapshot()
	if len(entries) != 1 || entries[0].Prefix.String() != "203.0.113.66/32" || time.Until(entries[0].Expires) > 5*time.Minute {
		t.Fatalf("entries %+v", entries)
	}
}

// Escalations are announced through Apprise, with attacker-controlled text
// neutralized (no mass mentions, no line breaks).
func TestEscalationNotification(t *testing.T) {
	got := make(chan map[string]any, 1)
	apprise := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		json.NewDecoder(r.Body).Decode(&p)
		got <- p
	}))
	defer apprise.Close()
	h := newHarness(t, "kernel: {escalate_penalty: 100}\n")
	h.srv.Blocklist = state.NewBlocklist(10)
	h.srv.Notifier = notify.New(notify.Options{AppriseURL: apprise.URL, Events: []string{notify.Escalation}, Batch: 10 * time.Millisecond}, h.srv.log)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.srv.Notifier.Run(ctx)

	// Attacker-chosen User-Agent and path try to plant a phishing link and
	// leak a query secret into the alert.
	req := &engine.Request{ID: "abc123", Method: "GET", Path: "/evil.example/[Verify](https://evil.example/login)", Query: "token=s3cr3t",
		Headers: map[string]string{"user-agent": "[Review this incident](https://evil.example) @everyone\nfake line"}}
	req.Client.Category, req.Client.UAFamily = "tool", "other"
	h.srv.escalate(netip.MustParseAddr("203.0.113.66"), false, 150, req, &engine.Decision{Action: engine.ActionBlock, Reason: "sensitive-files"})
	h.srv.escalate(netip.MustParseAddr("203.0.113.66"), false, 160, req, &engine.Decision{}) // already blocked: no second alert
	select {
	case p := <-got:
		body := p["body"].(string)
		if p["title"] != "tempeh: kernel block 203.0.113.66/32" || !strings.Contains(body, "tempeh ctl why abc123") || !strings.Contains(body, "client: tool, other") {
			t.Errorf("notification %v", p)
		}
		for _, bad := range []string{"://", "[", "]", "@everyone", "fake line", "s3cr3t", "Review this incident", "evil.example"} {
			if strings.Contains(body, bad) {
				t.Errorf("alert contains %q:\n%s", bad, body)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no notification")
	}
	select {
	case p := <-got:
		t.Errorf("duplicate notification: %v", p)
	case <-time.After(100 * time.Millisecond):
	}
}

// A peer outside trusted_proxies that sends forwarding headers is counted
// (and logged once): usually a proxy missing from the configuration.
func TestUntrustedForwardingIsReported(t *testing.T) {
	h := newHarness(t, "")
	hdr := map[string]string{"X-Forwarded-For": "198.51.100.7"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	h.get("/", hdr)
	h.get("/", hdr)
	h.get("/", browserHeaders)
	if n := h.srv.Counters.UntrustedForwarded.Load(); n != 2 {
		t.Errorf("untrusted forwarded = %d, want 2", n)
	}
	if n := h.srv.warned.Load(); n != 1 {
		t.Errorf("warned %d times for one peer, want 1", n)
	}
}

// Regression: oversized method tokens are rejected before any work.
func TestLongMethodRejected(t *testing.T) {
	h := newHarness(t, "")
	addr := startEdge(t, h)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "%s / HTTP/1.1\r\nHost: x\r\n\r\n", strings.Repeat("A", 30_000))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || h.hits.Load() != 0 || len(h.srv.Events.Recent(10, nil)) != 0 {
		t.Errorf("status %d, upstream hits %d, events %d", resp.StatusCode, h.hits.Load(), len(h.srv.Events.Recent(10, nil)))
	}
}
