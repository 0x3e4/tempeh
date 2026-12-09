package edge

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A client that stops reading an answer is cut off once a write has
// waited limits.send_timeout for it, not held for as long as it likes.
func TestSendTimeoutCutsStalledClient(t *testing.T) {
	h := newHarness(t, "limits: {send_timeout: 1s}\n")
	conn, err := net.Dial("tcp", strings.TrimPrefix(h.front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.(*net.TCPConn).SetReadBuffer(64 << 10)
	fmt.Fprintf(conn, "GET /big HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: %s\r\n\r\n", browserUA)
	br := bufio.NewReaderSize(conn, 4<<10)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second) // reads nothing more
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := io.Copy(io.Discard, resp.Body)
	if err == nil || n >= 32<<20 {
		t.Fatalf("read %d bytes, %v: the stalled client was not cut off", n, err)
	}
}

// A stream that waits longer than send_timeout between two writes is
// not cut off: the bound is on a write, not on the wait. Over HTTP/2 too,
// where a stream's deadline would reset it while nothing is written.
func TestSendTimeoutKeepsSlowStreams(t *testing.T) {
	h := newHarness(t, "limits: {send_timeout: 1s}\n")
	// Unencrypted HTTP/2: no TLS whose fingerprint the rules would weigh.
	h2 := httptest.NewUnstartedServer(h.srv)
	h2.Config.Protocols = new(http.Protocols)
	h2.Config.Protocols.SetUnencryptedHTTP2(true)
	h2.Start()
	defer h2.Close()
	tr := &http.Transport{Protocols: new(http.Protocols)}
	tr.Protocols.SetUnencryptedHTTP2(true)
	defer tr.CloseIdleConnections()
	for name, c := range map[string]struct {
		url    string
		client *http.Client
	}{"HTTP/1.1": {h.front.URL, http.DefaultClient}, "HTTP/2": {h2.URL, &http.Client{Transport: tr}}} {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, c.url+"/drip", nil)
			req.Host = "shop.example.com"
			req.Header.Set("User-Agent", browserUA)
			resp, err := c.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil || resp.ProtoMajor != int(name[5]-'0') || strings.Count(string(b), "tick") != 2 {
				t.Fatalf("%s %d: %d bytes, %v", resp.Proto, resp.StatusCode, len(b), err)
			}
		})
	}
}
