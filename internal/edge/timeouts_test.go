package edge

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
)

// slowApp is slow before its headers on /slow and /reports, slow after them
// on /stream, takes uploads on /upload, and switches protocols on /ws,
// echoing what comes.
func slowApp(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/x") {
		case "/slow", "/reports":
			time.Sleep(1300 * time.Millisecond)
			io.WriteString(w, "late")
		case "/stream":
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			time.Sleep(1300 * time.Millisecond)
			io.WriteString(w, "streamed")
		case "/upload":
			b, _ := io.ReadAll(r.Body)
			io.WriteString(w, "got "+string(b))
		case "/ws", "/ws/forever":
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
			brw.Flush()
			io.Copy(conn, brw) // echo until either side closes
		default:
			io.WriteString(w, "ok")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func timeoutHarness(t *testing.T) *harness {
	t.Helper()
	app := slowApp(t)
	return newHarness(t, `backends:
  app: {upstream: `+app.URL+`, timeout: {response: 1s, idle: 1s}}
routes:
  shop.example.com:
    - {name: reports, path: /reports, backend: app, timeout: {response: 5s}}
    - {name: uploads, path: /upload, backend: app, timeout: {read: 1s}}
    - {name: ws-forever, path: /ws/forever, upstream: `+app.URL+`/x}
    - {name: app, backend: app}
`)
}

// The wait for the response headers is the route's, else its backend's;
// what follows them is not timed.
func TestResponseTimeout(t *testing.T) {
	h := timeoutHarness(t)
	start := time.Now()
	code, body, ev := h.sendAs("GET", "shop.example.com", "/slow", nil)
	if code != http.StatusGatewayTimeout || time.Since(start) > 1200*time.Millisecond {
		t.Errorf("past the backend's timeout: %d %q after %s", code, body, time.Since(start))
	}
	if ev.Request.Backend != "app" {
		t.Errorf("backend %q", ev.Request.Backend)
	}
	if code, body, _ := h.sendAs("GET", "shop.example.com", "/reports", nil); code != 200 || body != "late" {
		t.Errorf("the route's longer timeout: %d %q", code, body)
	}
	if code, body, _ := h.sendAs("GET", "shop.example.com", "/stream", nil); code != 200 || body != "streamed" {
		t.Errorf("a slow body after quick headers: %d %q", code, body)
	}
}

// rawRequest sends a request over a connection of its own, the body in two
// parts with a pause between, and returns the status line.
func rawRequest(t *testing.T, h *harness, path string, pause time.Duration) string {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(h.front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "POST "+path+" HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: "+browserUA+
		"\r\nAccept-Language: en\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello")
	time.Sleep(pause)
	io.WriteString(c, "world")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, _ := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line)
}

// A route's read timeout bounds the upload: a body that stalls past it is
// not taken; the same pause on a route with limits.read_timeout is fine.
func TestReadTimeout(t *testing.T) {
	h := timeoutHarness(t)
	if line := rawRequest(t, h, "/upload", 1500*time.Millisecond); strings.Contains(line, " 200 ") {
		t.Errorf("a stalled upload past the route's read timeout: %q", line)
	}
	h = timeoutHarness(t)
	if line := rawRequest(t, h, "/other", 1500*time.Millisecond); !strings.Contains(line, " 200 ") {
		t.Errorf("the same pause under limits.read_timeout: %q", line)
	}
}

// upgrade opens an upgraded connection through tempeh.
func upgrade(t *testing.T, h *harness, path string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(h.front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: "+browserUA+
		"\r\nAccept-Language: en\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	return c, br
}

// An upgraded connection that carries nothing for timeout.idle is closed;
// traffic either way keeps it open; without idle it stays for the default.
func TestIdleTimeout(t *testing.T) {
	h := timeoutHarness(t)
	c, br := upgrade(t, h, "/ws")
	for range 4 { // 2s of traffic, every half second: more than idle in all
		io.WriteString(c, "ping\n")
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if line, err := br.ReadString('\n'); err != nil || line != "ping\n" {
			t.Fatalf("echo while busy: %q %v", line, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	start := time.Now()
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	if _, err := br.ReadByte(); err == nil || time.Since(start) > 2500*time.Millisecond {
		t.Errorf("a silent connection: %v after %s", err, time.Since(start))
	}

	c, br = upgrade(t, h, "/ws/forever") // a route of its own without idle
	c.SetReadDeadline(time.Now().Add(1800 * time.Millisecond))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("data from nowhere")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Errorf("without idle the connection was closed: %v", err)
	}
}

// Without timeout.idle on the route or its upstream, a WebSocket silent
// for defaultIdleTimeout is closed: one left behind does not hold its
// upstream connection for good.
func TestIdleTimeoutDefault(t *testing.T) {
	for _, c := range []struct {
		choice routeChoice
		want   time.Duration
	}{
		{routeChoice{}, defaultIdleTimeout},
		{routeChoice{up: &upstream{}}, defaultIdleTimeout},
		{routeChoice{up: &upstream{idle: time.Hour}}, time.Hour},
		{routeChoice{route: &route{idle: time.Minute}, up: &upstream{idle: time.Hour}}, time.Minute},
		{routeChoice{route: &route{}, up: &upstream{}}, defaultIdleTimeout},
	} {
		if got := c.choice.idleTimeout(); got != c.want {
			t.Errorf("%+v: %s, want %s", c.choice, got, c.want)
		}
	}
	if defaultIdleTimeout != 10*time.Minute {
		t.Errorf("default %s: the docs say 10m", defaultIdleTimeout)
	}
}

// connect bounds the dial and the TLS handshake.
func TestConnectTimeout(t *testing.T) {
	u, _ := url.Parse("http://203.0.113.1:80")
	tr, ok := upstreamTransport(u, false, config.TLSVerifyFull, false, nil, nil, 2*time.Second).(*http.Transport)
	if !ok || tr.TLSHandshakeTimeout != 2*time.Second || tr.ResponseHeaderTimeout != 0 {
		t.Fatalf("transport: %T %v", tr, tr)
	}
	tr, _ = upstreamTransport(u, false, config.TLSVerifyFull, false, nil, nil, 0).(*http.Transport)
	if tr.TLSHandshakeTimeout != defaultConnectTimeout {
		t.Errorf("default: %s", tr.TLSHandshakeTimeout)
	}
}

// rtFunc is a RoundTripper from a function.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The wait on the upstream does not run while the visitor's body is
// awaited: an upload slower than timeout.response is the visitor's time.
// An upstream that does not take the body, or does not answer once it
// has it, is given d.
func TestResponseWaitPausesForTheBody(t *testing.T) {
	const d = 200 * time.Millisecond
	reads := rtFunc(func(r *http.Request) (*http.Response, error) {
		io.Copy(io.Discard, r.Body) // the upload takes 500ms
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	slow := io.MultiReader(strings.NewReader("a"), readerFunc(func([]byte) (int, error) {
		time.Sleep(500 * time.Millisecond)
		return 0, io.EOF
	}))
	r := httptest.NewRequest("POST", "http://shop.example.com/upload", slow)
	if resp, err := roundTripWithin(reads, r, d); err != nil {
		t.Fatalf("a slow upload: %v", err)
	} else {
		resp.Body.Close()
	}

	for name, rt := range map[string]rtFunc{
		"takes no body": func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		},
		"stops taking it": func(r *http.Request) (*http.Response, error) {
			r.Body.Read(make([]byte, 1))
			<-r.Context().Done()
			return nil, r.Context().Err()
		},
		"does not answer": func(r *http.Request) (*http.Response, error) {
			io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
			return nil, r.Context().Err()
		},
	} {
		r := httptest.NewRequest("POST", "http://shop.example.com/upload", strings.NewReader("body"))
		start := time.Now()
		_, err := roundTripWithin(rt, r, d)
		if _, ok := err.(errResponseTimeout); !ok || time.Since(start) > 2*time.Second {
			t.Errorf("an upstream that %s: %v after %v", name, err, time.Since(start))
		}
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// An upstream that closes while tempeh waits for the visitor's body (its
// own body timeout) failed for the visitor's slowness: errVisitorSlow,
// which no address is charged for.
func TestUpstreamGivesUpOnSlowBody(t *testing.T) {
	gaveUp := errors.New("connection reset by peer")
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		go io.Copy(io.Discard, r.Body)
		time.Sleep(100 * time.Millisecond) // the visitor's next bytes are 400ms away
		return nil, gaveUp
	})
	slow := io.MultiReader(strings.NewReader("a"), readerFunc(func([]byte) (int, error) {
		time.Sleep(400 * time.Millisecond)
		return 0, io.EOF
	}))
	r := httptest.NewRequest("POST", "http://shop.example.com/upload", slow)
	_, err := roundTripWithin(rt, r, time.Second)
	if !errors.As(err, new(errVisitorSlow)) || !errors.Is(err, gaveUp) {
		t.Errorf("got %v", err)
	}
}
