package edge

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/room"
)

// waitMeasure polls the host's load until ok holds, or about 4s.
func waitMeasure(h *harness, host string, ok func(room.Measure) bool) room.Measure {
	var m room.Measure
	for range 400 {
		if m = h.srv.Load.Measures(time.Now())[host]; ok(m) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return m
}

// A visitor that uploads slowly, or pauses halfway, is not at the
// upstream while tempeh waits for its body, and its pace is not the
// upstream's time to the first byte: slow uploads open no waiting room.
func TestSlowUploadIsNotUpstreamTime(t *testing.T) {
	for _, extra := range []string{"", "cache:\n  hosts: [\"*\"]\n"} { // on a cache's host the cache times the upstream
		t.Run(fmt.Sprintf("cache=%v", extra != ""), func(t *testing.T) { slowUpload(t, extra) })
	}
}

func slowUpload(t *testing.T, extra string) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nwaiting_room: {auto: {in_flight: 1, latency: 300ms, for: 10m}}\n"+extra)
	h.srv.Load = room.NewLoad()
	addr := strings.TrimPrefix(h.front.URL, "http://")
	const host = "shop.example.com"
	const size = 400 << 10 // past limits.buffer_body: streamed to the upstream as it comes
	conns := make([]net.Conn, 3)
	for i := range conns {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conns[i] = conn
		fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nX-Forwarded-For: 198.51.100.%d\r\n\r\n", host, browserUA, size, 10+i)
		conn.Write([]byte(strings.Repeat("a", 200<<10)))
	}
	// Paused halfway: tempeh is at the upstream with the first part, and
	// waits for the rest.
	time.Sleep(500 * time.Millisecond)
	if m := h.srv.Load.Measures(time.Now())[host]; m.InFlight != 0 {
		t.Errorf("paused uploads counted at the upstream: %+v", m)
	}
	h.srv.WatchLoad(context.Background(), time.Now())
	if b, ok := h.srv.Bypass.Active(host); ok {
		t.Fatalf("the waiting room opened on paused uploads: %+v", b)
	}
	for _, conn := range conns {
		conn.Write([]byte(strings.Repeat("a", size-200<<10)))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("upload: %d", resp.StatusCode)
		}
	}
	// Answered, and no time to go by: the visitors had a part in it.
	m := waitMeasure(h, host, func(m room.Measure) bool { return m.Answers >= 3 && m.InFlight == 0 })
	if m.Answers < 3 || m.Timed != 0 || m.Median != 0 {
		t.Errorf("the visitors' pause taken as the upstream's time: %+v", m)
	}
}

// Held back while the upstream was at work, a body makes the upstream
// look no faster: a paced request gives no time either way. One sent at
// once is timed, an empty chunked body and a lone Upgrade header too.
func TestPacedGivesNoTime(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	h.srv.Load = room.NewLoad()
	addr := strings.TrimPrefix(h.front.URL, "http://")
	const host = "shop.example.com"
	send := func(head, body string, pause time.Duration, rest string) {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "%sHost: %s\r\nUser-Agent: %s\r\nX-Forwarded-For: 198.51.100.9\r\n\r\n%s", head, host, browserUA, body)
		time.Sleep(pause)
		conn.Write([]byte(rest))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	const size = 200 << 10
	// /heavy works 30ms, then reads the body, which comes 300ms later.
	send(fmt.Sprintf("POST /heavy HTTP/1.1\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n", size),
		strings.Repeat("a", 100<<10), 300*time.Millisecond, strings.Repeat("a", size-100<<10))
	m := waitMeasure(h, host, func(m room.Measure) bool { return m.Answers >= 1 && m.InFlight == 0 })
	if m.Answers != 1 || m.Timed != 0 {
		t.Fatalf("a held-back body timed: %+v", m)
	}
	send(fmt.Sprintf("POST /heavy HTTP/1.1\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n", size), strings.Repeat("a", size), 0, "")
	send("GET /heavy HTTP/1.1\r\nAccept: text/html\r\nTransfer-Encoding: chunked\r\n", "0\r\n\r\n", 0, "")
	send("GET /heavy HTTP/1.1\r\nAccept: text/html\r\nUpgrade: x-anything\r\n", "", 0, "")
	m = waitMeasure(h, host, func(m room.Measure) bool { return m.Answers >= 4 && m.InFlight == 0 })
	if m.Answers != 4 || m.Timed != 3 {
		t.Errorf("sent at once, empty, or with a lone Upgrade: %+v", m)
	}
}

// An upstream that sheds load answers 503 without reading the body: a
// client holding its body open is no answer that did not fail, thinning
// the share of those that did.
func TestOpenBodyDoesNotThinErrors(t *testing.T) {
	rc := &reqCtx{visitor: &pacedBody{started: true}}
	rc.measureAnswer(time.Now().Add(-10*time.Millisecond), time.Now())
	if got := rc.loadTTFB(); got >= 0 {
		t.Errorf("an answer while the body was open counts: %v", got)
	}
	rc = &reqCtx{clientEnded: true}
	if got := rc.loadTTFB(); got >= 0 {
		t.Errorf("a request the client ended counts: %v", got)
	}
	rc = &reqCtx{visitor: &pacedBody{started: true, ended: true, total: time.Second}}
	rc.measureAnswer(time.Now().Add(-2*time.Second), time.Now())
	if got := rc.loadTTFB(); got != 0 || !rc.paced {
		t.Errorf("a paced answer: counted without a time, not %v", got)
	}
}

// tempeh's own page in place of the upstream's answer goes at the
// client's pace: the request leaves the host's load before it.
func TestErrorPageEndsFlight(t *testing.T) {
	l := room.NewLoad()
	rc := &reqCtx{flight: l.Begin("shop.example.com", time.Now()), upstreamBad: true}
	w := flightEnd{ResponseWriter: blockingWriter{httptest.NewRecorder()}, rc: rc}
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusBadGateway)
	if m := l.Measures(time.Now())["shop.example.com"]; m.InFlight != 0 || m.Failed != 1 {
		t.Errorf("before the page: %+v", m)
	}
}

// blockingWriter stands for a client that reads nothing: its first write
// would block; here it only must come after the flight ended.
type blockingWriter struct{ http.ResponseWriter }

// A visitor that stops reading the answer keeps it at the upstream no
// longer than the upstream took to begin it.
func TestSlowReaderIsNotUpstreamLoad(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nwaiting_room: {auto: {in_flight: 1, for: 10m}}\n")
	h.srv.Load = room.NewLoad()
	addr := strings.TrimPrefix(h.front.URL, "http://")
	const host = "shop.example.com"
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET /big HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: text/html\r\nX-Forwarded-For: 198.51.100.7\r\n\r\n", host, browserUA)
	line, err := bufio.NewReader(conn).ReadString('\n') // the status line, and then not another byte
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("%q %v", line, err)
	}
	m := waitMeasure(h, host, func(m room.Measure) bool { return m.Answers >= 1 })
	if m.InFlight != 0 || m.Answers != 1 {
		t.Errorf("a reader that stopped counted at the upstream: %+v", m)
	}
	h.srv.WatchLoad(context.Background(), time.Now())
	if b, ok := h.srv.Bypass.Active(host); ok {
		t.Errorf("the waiting room opened on a slow reader: %+v", b)
	}
}
