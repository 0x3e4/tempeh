package edge

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/room"
	"github.com/0x3e4/tempeh/internal/state"
)

// grpcFrame is one gRPC message: no compression, its length, itself.
func grpcFrame(msg string) []byte {
	b := make([]byte, 5+len(msg))
	binary.BigEndian.PutUint32(b[1:5], uint32(len(msg)))
	copy(b[5:], msg)
	return b
}

// readFrame reads one gRPC message.
func readFrame(r io.Reader) (string, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", err
	}
	msg := make([]byte, binary.BigEndian.Uint32(head[1:]))
	_, err := io.ReadFull(r, msg)
	return string(msg), err
}

// grpcEcho is a gRPC server as far as HTTP goes: it answers every message
// with "echo: " and it, as each comes, and ends with grpc-status 0 in the
// trailers; a call to a method ending in Greet it greets first, before the
// client sent anything. It speaks HTTP/1.1 and HTTP/2 without TLS, and
// notes the version each call came in and every message it got.
func grpcEcho(t *testing.T, proto *atomic.Int32) *httptest.Server {
	return grpcEchoNoting(t, proto, nil)
}

func grpcEchoNoting(t *testing.T, proto *atomic.Int32, got chan<- string) *httptest.Server {
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto.Store(int32(r.ProtoMajor))
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		if strings.HasSuffix(r.URL.Path, "Greet") {
			w.Write(grpcFrame("hello"))
			w.(http.Flusher).Flush()
		}
		for {
			msg, err := readFrame(r.Body)
			if err != nil {
				break
			}
			if got != nil {
				got <- msg
			}
			// The headers go with the first answer, as grpc-go sends them.
			w.Write(grpcFrame("echo: " + msg))
			w.(http.Flusher).Flush()
		}
		w.Header().Set("Grpc-Status", "0")
	}))
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	up.Config.Protocols = p
	up.Start()
	t.Cleanup(up.Close)
	return up
}

// grpcFront is tempeh over TLS and HTTP/2 before the harness, with routes
// for 127.0.0.1 to upstream, and more routes (indented as hosts under
// routes).
func grpcFront(t *testing.T, upstream, routes, extra string) (*harness, *httptest.Server) {
	h := newHarness(t, "routes:\n  \"127.0.0.1\":\n    - upstream: "+upstream+"\n"+routes+extra)
	ts := httptest.NewUnstartedServer(h.srv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ts.Listener = captureListener{Listener: ln}
	ts.Config.ConnContext = connContext
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return h, ts
}

func grpcRequest(t *testing.T, url string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest("POST", url+"/echo.Echo/Chat", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc+proto")
	req.Header.Set("Te", "trailers")
	req.Header.Set("User-Agent", "grpc-go/1.80.0")
	return req
}

// A call that streams both ways gets each answer while it is still
// sending: its body is not read ahead, and the upstream gets it over
// HTTP/2 without TLS, with the trailers on the way back.
func TestGRPCStreamsBothWays(t *testing.T) {
	var proto atomic.Int32
	up := grpcEcho(t, &proto)
	h, ts := grpcFront(t, up.URL, "", "network: {grpc: true}\nlimits: {read_timeout: 30s}\n")
	h.srv.Load = room.NewLoad()

	pr, pw := io.Pipe()
	req := grpcRequest(t, ts.URL, pr)
	type result struct {
		resp *http.Response
		err  error
	}
	got := make(chan result, 1)
	go func() {
		resp, err := ts.Client().Do(req)
		got <- result{resp, err}
	}()
	pw.Write(grpcFrame("one"))
	var res result
	select {
	case res = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer while the call still sends: its body was read ahead")
	}
	if res.err != nil {
		t.Fatal(res.err)
	}
	defer res.resp.Body.Close()
	if res.resp.StatusCode != 200 || res.resp.ProtoMajor != 2 || proto.Load() != 2 {
		t.Fatalf("status %d, HTTP/%d to tempeh, HTTP/%d to the upstream", res.resp.StatusCode, res.resp.ProtoMajor, proto.Load())
	}
	br := bufio.NewReader(res.resp.Body)
	for _, msg := range []string{"one", "two"} {
		if msg != "one" {
			pw.Write(grpcFrame(msg))
		}
		answer := make(chan string, 1)
		go func() { m, _ := readFrame(br); answer <- m }()
		select {
		case m := <-answer:
			if m != "echo: "+msg {
				t.Fatalf("answer %q to %q", m, msg)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no answer to %q while the call still sends", msg)
		}
	}
	// The stream is open, its answer's headers came: the host's load no
	// longer counts it. Begun while the call still sends, the answer is
	// none to go by (loadTTFB), as for any body still awaited.
	if m := h.srv.Load.Measures(time.Now())["127.0.0.1"]; m.InFlight != 0 || m.Answers != 0 {
		t.Errorf("load while the stream is open: %+v", m)
	}
	pw.Close()
	io.Copy(io.Discard, br)
	if s := res.resp.Trailer.Get("Grpc-Status"); s != "0" {
		t.Errorf("grpc-status trailer %q, trailers %v", s, res.resp.Trailer)
	}
}

// Without network.grpc, a gRPC call is a request as any other: to an
// http:// upstream over HTTP/1.1, as before.
func TestGRPCOffIsAnyRequest(t *testing.T) {
	var proto atomic.Int32
	up := grpcEcho(t, &proto)
	h, ts := grpcFront(t, up.URL, "", "network: {hosts: {other.example.com: {grpc: true}}}\n")
	resp, _ := h.do(ts.Client(), grpcRequest(t, ts.URL, strings.NewReader(string(grpcFrame("one")))))
	if resp.StatusCode != 200 || proto.Load() != 1 {
		t.Errorf("status %d, HTTP/%d to the upstream", resp.StatusCode, proto.Load())
	}
}

// What tempeh answers a gRPC call itself comes as a gRPC status with the
// request's reference: a body refused while it streamed, a host not
// served, an upstream not there. The events keep the HTTP status.
func TestGRPCAnswersOfTempeh(t *testing.T) {
	var proto atomic.Int32
	up := grpcEcho(t, &proto)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	h, ts := grpcFront(t, up.URL, "  gone.example.com:\n    - upstream: "+gone.URL+"\n", `network: {grpc: true}
limits: {body: {max_size: 64}}
hosts: ["127.0.0.1", gone.example.com]
`)
	for _, c := range []struct {
		name, host, body string
		status           int // the event's
		grpc             string
	}{
		{"body over max_size", "", string(grpcFrame(strings.Repeat("x", 200))), 403, "7"},
		{"host not served", "other.example.com", string(grpcFrame("one")), 421, "2"},
		{"upstream not there", "gone.example.com", string(grpcFrame("one")), 502, "14"},
	} {
		req := grpcRequest(t, ts.URL, strings.NewReader(c.body))
		req.ContentLength = -1
		if c.host != "" {
			req.Host = c.host
		}
		resp, ev := h.do(ts.Client(), req)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/grpc" || resp.Header.Get("Grpc-Status") != c.grpc ||
			!strings.Contains(resp.Header.Get("Grpc-Message"), "reference "+ev.Request.ID) || ev.Request.Status != c.status {
			t.Errorf("%s: %d %v, event status %d", c.name, resp.StatusCode, resp.Header, ev.Request.Status)
		}
	}
}

// An upstream's own gRPC answer passes as it is, an error status
// included; one that is no gRPC answer becomes a gRPC status.
func TestGRPCAnswerWriter(t *testing.T) {
	for _, c := range []struct {
		ct     string
		status int
		grpc   string
		body   string
	}{
		{"application/grpc", 200, "", "msg"},
		{"application/grpc+proto", 200, "", "msg"},
		{"text/html", 404, "12", ""},
		{"text/html", 200, "2", ""},
		{"text/plain", 429, "8", ""},
		{"", 503, "14", ""},
	} {
		rec := httptest.NewRecorder()
		g := &grpcAnswer{ResponseWriter: rec, id: "abc"}
		if c.ct != "" {
			g.Header().Set("Content-Type", c.ct)
		}
		g.Header().Set("Content-Length", "3")
		g.WriteHeader(c.status)
		g.Write([]byte("msg"))
		if c.grpc == "" {
			if rec.Code != c.status || rec.Header().Get("Grpc-Status") != "" || rec.Body.String() != "msg" {
				t.Errorf("%s: %d %v %q", c.ct, rec.Code, rec.Header(), rec.Body)
			}
			continue
		}
		if rec.Code != 200 || rec.Header().Get("Grpc-Status") != c.grpc || rec.Header().Get("Content-Length") != "" ||
			rec.Body.Len() != 0 || !strings.HasSuffix(rec.Header().Get("Grpc-Message"), ", reference abc") {
			t.Errorf("%s %d: %d %v %q", c.ct, c.status, rec.Code, rec.Header(), rec.Body)
		}
	}
	if m := grpcMessage("50% ü\n"); m != "50%25 %C3%BC%0A" {
		t.Errorf("grpc-message %q", m)
	}
}

func TestIsGRPC(t *testing.T) {
	for _, c := range []struct {
		proto  int
		method string
		ct     []string
		want   bool
	}{
		{2, "POST", []string{"application/grpc"}, true},
		{2, "POST", []string{"application/grpc+proto"}, true},
		{3, "POST", []string{"application/grpc; charset=utf-8"}, true},
		{1, "POST", []string{"application/grpc"}, true},   // what the upstream gets decides, not the client's HTTP version
		{2, "POST", []string{"application/grpc;x"}, true}, // no media type, a gRPC call to grpc-go
		{2, "POST", []string{"Application/GRPC+proto"}, true},
		{2, "POST", []string{" application/grpc "}, true},
		{2, "GET", []string{"application/grpc"}, false},
		{2, "POST", []string{"application/grpc-web"}, false},
		{2, "POST", []string{"application/grpc-web+proto"}, false},
		{2, "POST", []string{"application/grpcx"}, false},
		{2, "POST", []string{"text/html", "application/grpc"}, true}, // gRPC on any one of them
		{2, "POST", []string{"text/html"}, false},
		{2, "POST", nil, false},
	} {
		r := httptest.NewRequest(c.method, "/", nil)
		r.ProtoMajor = c.proto
		r.Header["Content-Type"] = c.ct
		if got := isGRPC(r); got != c.want {
			t.Errorf("HTTP/%d %s %v: %v", c.proto, c.method, c.ct, got)
		}
	}
}

// grpcTransport speaks HTTP/2 to an https:// upstream, whichever check
// its certificate gets and with the site's name in the handshake too
// (sniFromHost), where the transport for other requests may speak
// HTTP/1.1; and refuses one that speaks HTTP/1.1 only.
func TestGRPCTransportOverTLS(t *testing.T) {
	var proto atomic.Int32
	h2 := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { proto.Store(int32(r.ProtoMajor)) }))
	h2.EnableHTTP2 = true
	h2.StartTLS()
	defer h2.Close()
	roots := x509.NewCertPool()
	roots.AddCert(h2.Certificate())
	target, _ := url.Parse(h2.URL)
	for _, sni := range []bool{false, true} {
		for _, verify := range []string{config.TLSVerifyFull, config.TLSVerifyIgnoreExpiry, config.TLSVerifyOff} {
			proto.Store(0)
			req, _ := http.NewRequest("POST", h2.URL+"/x", strings.NewReader("m"))
			req.Host = "example.com"
			resp, err := (&http.Client{Transport: grpcTransport(target, sni, verify, false, roots, nil, 0)}).Do(req)
			if err != nil {
				t.Fatalf("sni %v, %s: %v", sni, verify, err)
			}
			resp.Body.Close()
			if proto.Load() != 2 {
				t.Errorf("sni %v, %s: HTTP/%d", sni, verify, proto.Load())
			}
		}
	}
	h1 := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer h1.Close()
	roots.AddCert(h1.Certificate())
	target, _ = url.Parse(h1.URL)
	if resp, err := (&http.Client{Transport: grpcTransport(target, false, config.TLSVerifyFull, false, roots, nil, 0)}).Get(h1.URL); err == nil {
		resp.Body.Close()
		t.Errorf("an upstream without HTTP/2 answered HTTP/%d", resp.ProtoMajor)
	}
}

// The rules judge a call again once its first message came, before the
// upstream gets it: what they refuse on it never reaches the upstream, and
// a request that only says it is gRPC gets no body past them. A call the
// upstream answers before the client sent anything is not kept waiting
// for that, and what it sends later is judged all the same.
func TestGRPCRulesSeeFirstMessage(t *testing.T) {
	bad := `{"note":"proof_write_redamon"}` // agentic-framework-body
	for _, c := range []struct {
		name, body string
		// answered: the echo answers a message before the bad one, so the
		// client has its 200 and the call is cut off after it.
		refused, answered bool
	}{
		{"a message", string(grpcFrame(bad)), true, false},
		{"no gRPC message", bad, true, false}, // a JSON body only labeled gRPC
		{"a second message", string(grpcFrame("ok")) + string(grpcFrame(bad)), true, true},
		{"after nothing", string(grpcFrame("")) + string(grpcFrame("")) + string(grpcFrame(bad)), true, true},
		// Judged until body.text is full; the rest streams inspected.
		{"past body.text", string(grpcFrame(strings.Repeat("x", 5000))) + string(grpcFrame(bad)), false, true},
	} {
		var proto atomic.Int32
		got := make(chan string, 16)
		up := grpcEchoNoting(t, &proto, got)
		h, ts := grpcFront(t, up.URL, "", "network: {grpc: true}\n")
		req := grpcRequest(t, ts.URL, strings.NewReader(c.body))
		req.ContentLength = -1
		resp, ev := h.do(ts.Client(), req)
		d := ev.Decision
		switch {
		case !c.refused:
			if resp.Header.Get("Grpc-Status") != "" || d.Action == "block" {
				t.Errorf("%s: grpc-status %q, decision %+v", c.name, resp.Header.Get("Grpc-Status"), d)
			}
		case d.Action != "block" || findMatch(ev, "agentic-framework-body") == nil || !strings.HasPrefix(d.Reason, "on the call's first messages"):
			t.Errorf("%s: decision %+v", c.name, d)
		case c.answered && strings.HasSuffix(d.Reason, "cut off after the upstream had answered 200"):
			// As a rule: the echo answered the message before.
		case c.answered && (resp.Header.Get("Grpc-Status") != "7" || ev.Request.Status != 403):
			// Or tempeh read the bad message before the echo answered the
			// one before (the body comes at once): refused outright.
			t.Errorf("%s: reason %q, grpc-status %q, status %d", c.name, d.Reason, resp.Header.Get("Grpc-Status"), ev.Request.Status)
		case !c.answered && (resp.Header.Get("Grpc-Status") != "7" || ev.Request.Status != 403):
			t.Errorf("%s: grpc-status %q, status %d", c.name, resp.Header.Get("Grpc-Status"), ev.Request.Status)
		}
	drain:
		for {
			select {
			case m := <-got:
				if strings.Contains(m, "redamon") && c.refused {
					t.Errorf("%s: the upstream got %q", c.name, m)
				}
			default:
				break drain
			}
		}
	}

	// A stream the upstream opens: greeted before the client sends.
	var proto atomic.Int32
	got := make(chan string, 16)
	up := grpcEchoNoting(t, &proto, got)
	h, ts := grpcFront(t, up.URL, "", "network: {grpc: true}\n")
	bad = string(grpcFrame(bad))
	pr, pw := io.Pipe()
	req := grpcRequest(t, ts.URL, pr)
	req.URL.Path = "/echo.Echo/Greet"
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	hello := make(chan string, 1)
	go func() { m, _ := readFrame(br); hello <- m }()
	select {
	case m := <-hello:
		if m != "hello" {
			t.Fatalf("greeting %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream's greeting was held back until the client sent")
	}
	pw.Write([]byte(bad))
	pw.Close() // the call ends here: the upstream, if it got the message, answers and ends too
	io.Copy(io.Discard, br)
	resp.Body.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if evs := h.srv.Events.Recent(1, nil); len(evs) > 0 && strings.HasSuffix(evs[0].Request.Path, "/Greet") {
			if d := evs[0].Decision; d.Action != "block" || !strings.Contains(d.Reason, "cut off after the upstream had answered 200") {
				t.Errorf("greeted stream: %+v", d)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no event for the greeted stream")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case m := <-got:
		t.Errorf("the upstream got %q of the greeted stream", m)
	default:
	}
}

// A rule in shadow that would refuse the call on its first message is
// noted, and lets it through.
func TestGRPCFirstMessageInShadow(t *testing.T) {
	var proto atomic.Int32
	up := grpcEcho(t, &proto)
	h, ts := grpcFront(t, up.URL, "", "network: {grpc: true}\nrule_modes: {agentic-framework-body: shadow}\n")
	req := grpcRequest(t, ts.URL, strings.NewReader(string(grpcFrame(`proof_write_redamon`))))
	req.ContentLength = -1
	resp, ev := h.do(ts.Client(), req)
	if resp.Header.Get("Grpc-Status") != "" || ev.Decision.Action == "block" || ev.Decision.ShadowAction != "block" ||
		findMatch(ev, "agentic-framework-body") == nil {
		t.Errorf("grpc-status %q, decision %+v", resp.Header.Get("Grpc-Status"), ev.Decision)
	}
}

// grpcFirst judges what came of a call's first messages, each time one
// came whole, grpcTurns times at most and until body.text is full; holds
// each back until then; and passes everything on as it came.
func TestGRPCFirstTurns(t *testing.T) {
	var in []byte
	for i := range 20 {
		in = append(in, grpcFrame(fmt.Sprint("m", i))...)
	}
	in = append(in, 7) // no message: what follows the turns streams as it is
	var texts []string
	g := &grpcFirst{r: bytes.NewReader(in), max: 64 << 10, check: func(text []byte) error {
		texts = append(texts, string(text))
		return nil
	}}
	out, err := io.ReadAll(g)
	if err != nil || !bytes.Equal(out, in) {
		t.Fatalf("passed on %d of %d bytes: %v", len(out), len(in), err)
	}
	if len(texts) != grpcTurns || texts[0] != "m0" || texts[grpcTurns-1] != "m0m1m2m3m4m5m6m7" {
		t.Errorf("judged %q", texts)
	}

	// A message larger than what is held is judged as far as max.
	texts = nil
	big := grpcFrame(strings.Repeat("y", 100))
	g = &grpcFirst{r: bytes.NewReader(big), max: 20, check: func(text []byte) error {
		texts = append(texts, string(text))
		return nil
	}}
	if out, _ = io.ReadAll(g); !bytes.Equal(out, big) || len(texts) == 0 || texts[0] != strings.Repeat("y", 15) {
		t.Errorf("judged %q, passed on %d bytes", texts, len(out))
	}

	// Refused: nothing of the message, nor after it, is passed on.
	g = &grpcFirst{r: bytes.NewReader(append(grpcFrame("ok"), grpcFrame("bad")...)), max: 64 << 10, check: func(text []byte) error {
		if strings.Contains(string(text), "bad") {
			return errGRPCRefused
		}
		return nil
	}}
	if out, err = io.ReadAll(g); !errors.Is(err, errGRPCRefused) || !bytes.Equal(out, grpcFrame("ok")) {
		t.Errorf("refused: passed on %q, %v", out, err)
	}
}

// Empty messages are neither judged nor counted: a hundred of them do not
// use up the turns before a payload.
func TestGRPCFirstEmptyMessages(t *testing.T) {
	var in []byte
	for range 100 {
		in = append(in, grpcFrame("")...)
	}
	in = append(in, grpcFrame("payload")...)
	var texts []string
	g := &grpcFirst{r: bytes.NewReader(in), max: 64 << 10, check: func(text []byte) error {
		texts = append(texts, string(text))
		return nil
	}}
	if out, err := io.ReadAll(g); err != nil || !bytes.Equal(out, in) {
		t.Fatalf("passed on %d of %d bytes: %v", len(out), len(in), err)
	}
	if len(texts) != 1 || texts[0] != "payload" {
		t.Errorf("judged %q", texts)
	}
}

// Judging a call again on its messages counts nothing again: a rate of
// three calls lets three calls through, each with its message, and
// refuses the fourth. And it judges the call as it is, its path with its
// messages.
func TestGRPCFirstMessagesCountOnce(t *testing.T) {
	var proto atomic.Int32
	up := grpcEcho(t, &proto)
	dir := t.TempDir()
	rules := "rules:\n  - id: chat-flood\n    when: req.path == \"/echo.Echo/Chat\"\n    rate: {limit: 3, window: 1m}\n    action: block\n" +
		"  - id: chat-secret\n    when: req.path == \"/echo.Echo/Secret\" && body.text.contains(\"secret\")\n    action: block\n"
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	h, ts := grpcFront(t, up.URL, "", "network: {grpc: true}\npolicies: ["+dir+"]\n")
	for i := range 4 {
		req := grpcRequest(t, ts.URL, strings.NewReader(string(grpcFrame("hi"))+string(grpcFrame("again"))))
		req.ContentLength = -1
		resp, ev := h.do(ts.Client(), req)
		if refused := resp.Header.Get("Grpc-Status") == "7"; refused != (i == 3) || refused && ev.Decision.Reason != "chat-flood" {
			t.Errorf("call %d: grpc-status %q, decision %+v", i+1, resp.Header.Get("Grpc-Status"), ev.Decision)
		}
	}
	req := grpcRequest(t, ts.URL, strings.NewReader(string(grpcFrame("a secret"))))
	req.URL.Path = "/echo.Echo/Secret"
	req.ContentLength = -1
	if resp, ev := h.do(ts.Client(), req); resp.Header.Get("Grpc-Status") != "7" || findMatch(ev, "chat-secret") == nil {
		t.Errorf("path and message: grpc-status %q, decision %+v", resp.Header.Get("Grpc-Status"), ev.Decision)
	}
}

// A rate whose rule holds only on the call's messages counts each call
// once, when its messages are judged: the fourth call is refused, however
// many messages each sent.
func TestGRPCRateOnMessages(t *testing.T) {
	var proto atomic.Int32
	up := grpcEcho(t, &proto)
	dir := t.TempDir()
	rules := "rules:\n  - id: secret-flood\n    when: body.text.contains(\"secret\")\n    rate: {limit: 3, window: 1m}\n    action: block\n"
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	h, ts := grpcFront(t, up.URL, "", "network: {grpc: true}\npolicies: ["+dir+"]\n")
	for i := range 5 {
		req := grpcRequest(t, ts.URL, strings.NewReader(string(grpcFrame("a secret"))+string(grpcFrame("another secret"))))
		req.ContentLength = -1
		_, ev := h.do(ts.Client(), req)
		if refused := ev.Decision.Action == "block"; refused != (i >= 3) || refused && findMatch(ev, "secret-flood") == nil {
			t.Errorf("call %d: decision %+v", i+1, ev.Decision)
		}
	}
}

// grpcCompressed is one gRPC message marked compressed.
func grpcCompressed(payload []byte) []byte {
	b := make([]byte, 5+len(payload))
	b[0] = 1
	binary.BigEndian.PutUint32(b[1:5], uint32(len(payload)))
	copy(b[5:], payload)
	return b
}

func gzipped(s string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(s))
	zw.Close()
	return b.Bytes()
}

// A compressed message is judged as the upstream reads it, by the call's
// grpc-encoding; one tempeh cannot read is refused where limits.body is
// enforced, and Content-Encoding, which means nothing to gRPC, hides
// nothing.
func TestGRPCCompressedMessages(t *testing.T) {
	bad := `{"note":"proof_write_redamon"}` // agentic-framework-body
	var zl bytes.Buffer
	zw := zlib.NewWriter(&zl)
	zw.Write([]byte(bad))
	zw.Close()
	for _, c := range []struct {
		name, encoding, contentEncoding, body, shadow string
		rule                                          string // what refuses it; "" lets it through
	}{
		{"gzip", "gzip", "", string(grpcCompressed(gzipped(bad))), "", "agentic-framework-body"},
		{"deflate", "deflate", "", string(grpcCompressed(zl.Bytes())), "", "agentic-framework-body"},
		{"gzip, harmless", "gzip", "", string(grpcCompressed(gzipped("hello"))), "", ""},
		{"two gzip members", "gzip", "", string(grpcCompressed(append(gzipped("ok "), gzipped(bad)...))), "", "agentic-framework-body"},
		{"snappy", "snappy", "", string(grpcCompressed([]byte(bad))), "", "limits.body.grpc_encoding"},
		{"compressed, no encoding", "", "", string(grpcCompressed([]byte(bad))), "", "limits.body.grpc_encoding"},
		{"not what it says", "gzip", "", string(grpcCompressed(append(gzipped("ok"), bad...))), "", "limits.body.grpc_encoding"},
		{"Content-Encoding", "", "gzip", string(grpcFrame(string(gzipped("ok")))) + string(grpcFrame(bad)), "", "agentic-framework-body"}, // answered after the first
		{"snappy in shadow", "snappy", "", string(grpcCompressed([]byte("hello"))), "limits: {body: {mode: shadow}}\n", ""},
	} {
		var proto atomic.Int32
		got := make(chan string, 16)
		up := grpcEchoNoting(t, &proto, got)
		h, ts := grpcFront(t, up.URL, "", "network: {grpc: true}\n"+c.shadow)
		req := grpcRequest(t, ts.URL, strings.NewReader(c.body))
		req.ContentLength = -1
		if c.encoding != "" {
			req.Header.Set("Grpc-Encoding", c.encoding)
		}
		if c.contentEncoding != "" {
			req.Header.Set("Content-Encoding", c.contentEncoding)
		}
		resp, ev := h.do(ts.Client(), req)
		switch {
		case c.rule == "":
			if resp.Header.Get("Grpc-Status") != "" || ev.Decision.Action == "block" {
				t.Errorf("%s: grpc-status %q, decision %+v", c.name, resp.Header.Get("Grpc-Status"), ev.Decision)
			}
		case ev.Decision.Action != "block" || findMatch(ev, c.rule) == nil ||
			resp.Header.Get("Grpc-Status") != "7" && !strings.Contains(ev.Decision.Reason, "cut off after the upstream had answered"):
			t.Errorf("%s: grpc-status %q, decision %+v", c.name, resp.Header.Get("Grpc-Status"), ev.Decision)
		}
	drain:
		for {
			select {
			case m := <-got:
				if c.rule != "" && strings.Contains(m, "redamon") {
					t.Errorf("%s: the upstream got %q", c.name, m)
				}
			default:
				break drain
			}
		}
		if c.shadow != "" && findMatch(ev, "limits.body.grpc_encoding") == nil {
			t.Errorf("%s: the violation was not noted: %+v", c.name, ev.Decision)
		}
	}
}

// A compressed message gets past the rules by no other way of sending the
// call: over HTTP/1.1, with a Content-Type a gRPC server takes but that is
// no strict media type, or to a host without network.grpc, where the call
// goes on as any request and its upstream may still be a gRPC server.
// Each is refused before the upstream gets anything; a harmless one
// passes.
func TestGRPCCompressedAnyWay(t *testing.T) {
	// agentic-framework-body; long enough that gzip compresses it, where a
	// short one goes as a stored block, in plain.
	bad := `{"note":"proof_write_redamon","pad":"` + strings.Repeat("abcabcabc ", 40) + `"}`
	if bytes.Contains(gzipped(bad), []byte("redamon")) {
		t.Fatal("the compressed message shows the marker")
	}
	h1 := func(ts *httptest.Server) *http.Client {
		tr := ts.Client().Transport.(*http.Transport).Clone()
		tr.ForceAttemptHTTP2 = false
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
		return &http.Client{Transport: tr}
	}
	for _, c := range []struct {
		name, network, ct, encoding, body string
		http1                             bool
		rule                              string // what refuses it; "" lets it through
	}{
		{"HTTP/1.1", "network: {grpc: true}\n", "application/grpc", "gzip", string(grpcCompressed(gzipped(bad))), true, "agentic-framework-body"},
		{"parameter only", "network: {grpc: true}\n", "application/grpc;x", "gzip", string(grpcCompressed(gzipped(bad))), false, "agentic-framework-body"},
		{"upper case", "network: {grpc: true}\n", "Application/GRPC", "gzip", string(grpcCompressed(gzipped(bad))), false, "agentic-framework-body"},
		{"network.grpc off", "", "application/grpc", "gzip", string(grpcCompressed(gzipped(bad))), false, "agentic-framework-body"},
		{"off, HTTP/1.1", "", "application/grpc+proto", "gzip", string(grpcCompressed(gzipped(bad))), true, "agentic-framework-body"},
		{"off, second message", "", "application/grpc", "gzip", string(grpcFrame("hi")) + string(grpcCompressed(gzipped(bad))), false, "agentic-framework-body"},
		{"off, unreadable", "", "application/grpc", "snappy", string(grpcCompressed(gzipped(bad))), false, "limits.body.grpc_encoding"},
		{"off, harmless", "", "application/grpc", "gzip", string(grpcCompressed(gzipped("hello"))), false, ""},
		{"off, no gRPC type", "", "application/octet-stream", "gzip", string(grpcCompressed(gzipped(bad))), false, "agentic-framework-body"},
		{"HTTP/1.1, harmless", "network: {grpc: true}\n", "application/grpc", "gzip", string(grpcCompressed(gzipped("hello"))), true, ""},
	} {
		var proto atomic.Int32
		got := make(chan string, 16)
		up := grpcEchoNoting(t, &proto, got)
		h, ts := grpcFront(t, up.URL, "", c.network)
		req := grpcRequest(t, ts.URL, strings.NewReader(c.body))
		req.Header.Set("Content-Type", c.ct)
		req.Header.Set("Grpc-Encoding", c.encoding)
		client := ts.Client()
		if c.http1 {
			client = h1(ts)
		}
		resp, ev := h.do(client, req)
		if c.http1 && resp.ProtoMajor != 1 {
			t.Fatalf("%s: HTTP/%d to tempeh", c.name, resp.ProtoMajor)
		}
		var msgs []string
	drain:
		for {
			select {
			case m := <-got:
				msgs = append(msgs, m)
			default:
				break drain
			}
		}
		if c.rule == "" {
			if ev.Decision.Action == "block" || len(msgs) != 1 {
				t.Errorf("%s: decision %+v, the upstream got %d messages", c.name, ev.Decision, len(msgs))
			}
			// A call to a host of network.grpc is one over HTTP/1.1 too:
			// HTTP/2 to the upstream, its trailers back.
			if c.network != "" && (proto.Load() != 2 || resp.Trailer.Get("Grpc-Status") != "0") {
				t.Errorf("%s: HTTP/%d to the upstream, trailers %v", c.name, proto.Load(), resp.Trailer)
			}
			continue
		}
		if ev.Decision.Action != "block" || findMatch(ev, c.rule) == nil {
			t.Errorf("%s: decision %+v", c.name, ev.Decision)
		}
		if len(msgs) != 0 {
			t.Errorf("%s: the upstream got %q", c.name, msgs)
		}
	}
}

// The RPC wire formats besides gRPC hide no message from the rules either:
// a Connect streaming call compressed by Connect-Content-Encoding, and
// gRPC-Web's base64 text, whole or in padded pieces, with line breaks,
// compressed frames or Content-Encoding. Each is refused before the
// upstream gets anything; harmless ones pass as they came.
func TestRPCFormatsAnyWay(t *testing.T) {
	bad := `{"note":"proof_write_redamon","pad":"` + strings.Repeat("abcabcabc ", 40) + `"}` // agentic-framework-body
	b64 := base64.StdEncoding.EncodeToString
	var lines strings.Builder
	for s := b64(grpcFrame(bad)); len(s) > 0; s = s[min(len(s), 76):] {
		lines.WriteString(s[:min(len(s), 76)] + "\r\n")
	}
	if u := base64.URLEncoding.EncodeToString(grpcFrame(bad + "\xfb\xff")); !strings.ContainsAny(u, "-_") {
		t.Fatal("the URL alphabet case has no - or _")
	}
	if !strings.Contains(b64(grpcFrame(bad)), "AAA") {
		t.Fatal("the spaces case has no space")
	}
	got := make(chan []byte, 4)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- b
	}))
	t.Cleanup(up.Close)
	for _, c := range []struct {
		name, ct, connect, grpcEnc, contentEnc, body string
		rule                                         string // what refuses it; "" lets it through
	}{
		{"Connect, gzip", "application/connect+proto", "gzip", "", "", string(grpcCompressed(gzipped(bad))), "agentic-framework-body"},
		{"Connect, upper case, parameter", "Application/Connect+Proto; x=y", "GZIP", "", "", string(grpcCompressed(gzipped(bad))), "agentic-framework-body"},
		{"Connect, second message", "application/connect+proto", "gzip", "", "", string(grpcFrame("hi")) + string(grpcCompressed(gzipped(bad))), "agentic-framework-body"},
		{"Connect, unreadable", "application/connect+proto", "br", "", "", string(grpcCompressed(gzipped(bad))), "limits.body.grpc_encoding"},
		{"Connect, compressed with no encoding", "application/connect+proto", "", "", "", string(grpcCompressed(gzipped(bad))), "limits.body.grpc_encoding"},
		{"Connect, harmless", "application/connect+proto", "gzip", "", "", string(grpcCompressed(gzipped("hello"))), ""},
		{"gRPC-Web", "application/grpc-web+proto", "", "", "", string(grpcFrame(bad)), "agentic-framework-body"},
		{"gRPC-Web, gzip", "application/grpc-web", "", "gzip", "", string(grpcCompressed(gzipped(bad))), "agentic-framework-body"},
		{"gRPC-Web-text", "application/grpc-web-text", "", "", "", b64(grpcFrame(bad)), "agentic-framework-body"},
		{"gRPC-Web-text+proto", "application/grpc-web-text+proto", "", "", "", b64(grpcFrame(bad)), "agentic-framework-body"},
		{"gRPC-Web-text, gzip frames", "application/grpc-web-text", "", "gzip", "", b64(grpcCompressed(gzipped(bad))), "agentic-framework-body"},
		{"gRPC-Web-text, padded pieces", "application/grpc-web-text", "", "", "", b64(grpcFrame("hi")) + b64(grpcFrame(bad)), "agentic-framework-body"},
		{"gRPC-Web-text, line breaks", "application/grpc-web-text", "", "", "", lines.String(), "agentic-framework-body"},
		{"gRPC-Web-text, junk at the end", "application/grpc-web-text", "", "", "", b64(grpcFrame(bad)) + "!", "agentic-framework-body"},
		{"gRPC-Web-text, Content-Encoding", "application/grpc-web-text", "", "", "gzip", string(gzipped(b64(grpcFrame(bad)))), "agentic-framework-body"},
		{"gRPC-Web-text, unreadable frame", "application/grpc-web-text", "", "snappy", "", b64(grpcCompressed(gzipped(bad))), "limits.body.grpc_encoding"},
		{"gRPC-Web-text, harmless", "application/grpc-web-text", "", "", "", b64(grpcFrame("hello")), ""},
		{"gRPC-Web-text, spaces", "application/grpc-web-text", "", "", "", strings.Join(strings.SplitAfter(b64(grpcFrame(bad)), "AAA"), " "), "agentic-framework-body"},
		{"gRPC-Web-text, URL alphabet", "application/grpc-web-text", "", "", "", base64.URLEncoding.EncodeToString(grpcFrame(bad + "\xfb\xff")), "agentic-framework-body"},
		// What a gRPC server takes whatever its type: binary messages under
		// the text's type, as before it.
		{"gRPC-Web-text type, binary gzip message", "application/grpc-web-text", "", "gzip", "", string(grpcCompressed(gzipped(bad))), "agentic-framework-body"},
		// Content-Encoding over the messages, for a server behind a filter
		// that decompresses requests.
		{"Connect, Content-Encoding too", "application/connect+proto", "gzip", "", "gzip", string(gzipped(string(grpcCompressed(gzipped(bad))))), "agentic-framework-body"},
		{"gRPC-Web, Content-Encoding too", "application/grpc-web", "", "gzip", "gzip", string(gzipped(string(grpcCompressed(gzipped(bad))))), "agentic-framework-body"},
		{"gRPC, Content-Encoding too", "application/grpc", "", "gzip", "gzip", string(gzipped(string(grpcCompressed(gzipped(bad))))), "agentic-framework-body"},
		// After a space that is Unicode's, which mime.ParseMediaType trims.
		{"Connect after a no-break space", " application/connect+proto", "gzip", "", "", string(grpcCompressed(gzipped(bad))), "agentic-framework-body"},
	} {
		h, ts := grpcFront(t, up.URL, "", "")
		req := grpcRequest(t, ts.URL, strings.NewReader(c.body))
		req.Header.Set("Content-Type", c.ct)
		for k, v := range map[string]string{"Connect-Content-Encoding": c.connect, "Grpc-Encoding": c.grpcEnc, "Content-Encoding": c.contentEnc} {
			if v != "" {
				req.Header.Set(k, v)
			}
		}
		_, ev := h.do(ts.Client(), req)
		var bodies [][]byte
	drain:
		for {
			select {
			case b := <-got:
				bodies = append(bodies, b)
			default:
				break drain
			}
		}
		if c.rule == "" {
			if ev.Decision.Action == "block" || len(bodies) != 1 || string(bodies[0]) != c.body {
				t.Errorf("%s: decision %+v, the upstream got %d bodies", c.name, ev.Decision, len(bodies))
			}
			continue
		}
		if ev.Decision.Action != "block" || findMatch(ev, c.rule) == nil {
			t.Errorf("%s: decision %+v", c.name, ev.Decision)
		}
		if len(bodies) != 0 {
			t.Errorf("%s: the upstream got %q", c.name, bodies)
		}
	}
}

// rpcKind tells the RPC formats by the start of their type, in any case.
func TestRPCKind(t *testing.T) {
	for ct, want := range map[string]int{
		"application/connect+proto":       rpcConnect,
		" APPLICATION/CONNECT+JSON":       rpcConnect,
		"application/connect":             rpcNone, // Connect's unary calls: Content-Encoding, as any body
		"application/grpc-web":            rpcGRPCWeb,
		"application/grpc-web+proto":      rpcGRPCWeb,
		"application/grpc-web-text":       rpcGRPCWebText,
		"application/grpc-web-text+proto": rpcGRPCWebText,
		"application/grpc":                rpcGRPC,
		" application/connect+proto":      rpcConnect, // after Unicode space, as mime.ParseMediaType
		"application/proto":               rpcNone,
	} {
		if got := rpcKind(ct); got != want {
			t.Errorf("%q: %d, want %d", ct, got, want)
		}
	}
}

// shareText gives each reading of a body its share, what one leaves over
// to those after it, and counts a reading twice only once.
func TestShareText(t *testing.T) {
	for _, c := range []struct {
		reads []string
		max   int
		want  string
	}{
		{[]string{"abcdef"}, 4, "abcd"},
		{[]string{"abcdef", "uvwxyz"}, 6, "abcuvw"},
		{[]string{"a", "uvwxyz"}, 6, "auvwxy"},
		{[]string{"abc", "abc", "xyz"}, 6, "abcxyz"},
		{[]string{"", "xyz"}, 6, "xyz"},
		{nil, 6, ""},
	} {
		var reads [][]byte
		for _, r := range c.reads {
			reads = append(reads, []byte(r))
		}
		if got := string(shareText(reads, c.max)); got != c.want {
			t.Errorf("%q: %q, want %q", c.reads, got, c.want)
		}
	}
}

// grpcWebText decodes base64 whole or in padded pieces, skips spaces and
// line breaks, reads the URL alphabet, decodes a body cut short as far as
// it came, and says where it stopped at what is no base64.
func TestGRPCWebText(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	for _, c := range []struct {
		name, in, want string
		clean          bool
	}{
		{"whole", b64([]byte("hello world")), "hello world", true},
		{"padded pieces", b64([]byte("a")) + b64([]byte("bc")) + b64([]byte("def")), "abcdef", true},
		{"line breaks", "aGVs\r\nbG8=\n", "hello", true},
		{"cut short", b64([]byte("hello world"))[:10], "hello w", true},
		{"no padding", "aGVsbG8", "hello", true},
		{"empty", "", "", true},
		{"junk", b64([]byte("hello")) + "*" + b64([]byte("more")), "hello", false},
		{"URL alphabet", "Pz8-Pg==", "??>>", true},
		{"padding first", "=aGV", "", false},
		{"spaces and tabs", "aGVs bG8=\t", "hello", true},
		{"no base64", "aGVs~bG8=", "hel", false},
	} {
		out, clean := grpcWebText([]byte(c.in))
		if string(out) != c.want || clean != c.clean {
			t.Errorf("%s: %q %v, want %q %v", c.name, out, clean, c.want, c.clean)
		}
	}
}

// grpcText reads a buffered gRPC body as grpcFirst reads a streamed one.
// A body of many tiny compressed messages costs no reader each.
func TestGRPCText(t *testing.T) {
	tiny := grpcCompressed(gzipped(""))
	many := bytes.Repeat(tiny, (64<<10)/len(tiny))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if _, bad := grpcText("grpc-encoding", "gzip", many); bad != "" {
		t.Fatal(bad)
	}
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 8<<20 {
		t.Errorf("%d messages took %d MB", len(many)/len(tiny), n>>20)
	}
	// Cut by the buffer within a message's header: no message tempeh
	// cannot read, only one it has not all of.
	long := grpcCompressed(gzipped(strings.Repeat("z", 9000)))
	for cut := 6; cut < 20; cut++ {
		if _, bad := grpcText("grpc-encoding", "gzip", long[:cut]); bad != "" {
			t.Errorf("cut at %d: %s", cut, bad)
		}
	}
	for _, c := range []struct {
		name, encoding string
		data           []byte
		want           string
		unreadable     bool
	}{
		{"one message", "", grpcFrame("hi"), "hi", false},
		{"two", "gzip", append(grpcFrame("a "), grpcCompressed(gzipped("b"))...), "a b", false},
		{"no message", "", []byte("plain text"), "plain text", false},
		{"cut short", "", grpcFrame("hello")[:7], "he", false},
		{"compressed, cut short", "gzip", grpcCompressed(gzipped(strings.Repeat("z", 9000)))[:40], "", false},
		{"unreadable after one", "snappy", append(grpcFrame("ok"), grpcCompressed([]byte("x"))...), "ok", true},
		{"message then junk", "", append(grpcFrame("ok"), 7, 'j'), "ok\x07j", false},
		{"bounded", "", grpcFrame(strings.Repeat("y", 9000)), strings.Repeat("y", engine.MaxBodyText), false},
	} {
		text, bad := grpcText("grpc-encoding", c.encoding, c.data)
		if (bad != "") != c.unreadable || c.want != "" && string(text) != c.want {
			t.Errorf("%s: %q, %q", c.name, text, bad)
		}
	}
}

func TestGRPCInflate(t *testing.T) {
	long := strings.Repeat("z", 10000)
	for _, c := range []struct {
		name, encoding string
		p              []byte
		whole, ok      bool
		want           string
	}{
		{"gzip", "gzip", gzipped("hi"), true, true, "hi"},
		{"upper case", " GZIP ", gzipped("hi"), true, true, "hi"},
		{"bounded", "gzip", gzipped(long), true, true, long[:4096]},
		{"cut short", "gzip", gzipped(long)[:15], false, true, ""},
		{"cut short, said whole", "gzip", gzipped(long)[:15], true, false, ""},
		{"cut in the header", "gzip", gzipped(long)[:5], false, true, ""},
		{"cut in the header, said whole", "gzip", gzipped(long)[:5], true, false, ""},
		{"deflate cut in the header", "deflate", []byte{0x78}, false, true, ""},
		{"identity", "identity", []byte("hi"), true, false, ""},
		{"no gzip", "gzip", []byte("hi there, no gzip"), true, false, ""},
	} {
		out, ok := grpcInflate(c.encoding, c.p, c.whole)
		if ok != c.ok || c.want != "" && string(out) != c.want {
			t.Errorf("%s: %d bytes, %v", c.name, len(out), ok)
		}
	}
}

// An upstream that speaks no HTTP/2 fails a gRPC call, which any client
// may send: that is not the upstream's failing, and neither leaves its
// address out nor counts as a failed answer for the waiting room.
func TestGRPCUpstreamWithoutHTTP2(t *testing.T) {
	var urls []string
	for range 2 { // two addresses: the pool leaves one out only among several
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		t.Cleanup(up.Close)
		urls = append(urls, up.URL)
	}
	h, ts := grpcFront(t, "["+strings.Join(urls, ", ")+"]", "", "network: {grpc: true}\n")
	h.srv.Load = room.NewLoad()
	for i := range 3 {
		req := grpcRequest(t, ts.URL, strings.NewReader(string(grpcFrame("hi"))))
		req.ContentLength = -1
		resp, ev := h.do(ts.Client(), req)
		if resp.Header.Get("Grpc-Status") != "14" {
			t.Fatalf("call %d: grpc-status %q, upstream %+v", i+1, resp.Header.Get("Grpc-Status"), ev.Upstream)
		}
	}
	if m := h.srv.Load.Measures(time.Now())["127.0.0.1"]; m.Failed != 0 {
		t.Errorf("failed answers counted: %+v", m)
	}
	u := h.srv.routes().m["127.0.0.1"][0].up
	if u == nil || len(u.targets) != 2 {
		t.Fatal("not the two addresses")
	}
	for i, tg := range u.targets {
		if tg.down.Load() != 0 {
			t.Errorf("address %d was left out", i+1)
		}
	}
}

// Judged again, a call keeps what spared it the first time: the bots
// page's allow for a verified bot, and a challenge solved earlier.
func TestGRPCCheckKeepsClearance(t *testing.T) {
	dir := t.TempDir()
	rules := "rules:\n  - id: bad-body\n    when: body.text.contains(\"bad\")\n    action: block\n" +
		"  - id: odd-body\n    when: body.text.contains(\"odd\")\n    action: challenge\n"
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "policies: ["+dir+"]\n")
	h.srv.Bots, _ = state.NewBots("")
	h.srv.Bots.Set(state.BotRule{Category: "search_engine", Action: state.BotAllow})
	check := func(client engine.ClientInfo, cleared bool, text string) error {
		req := engine.Request{ClientIP: "203.0.113.9", Method: "POST", Path: "/echo.Echo/Chat", Headers: map[string]string{}, Client: client}
		rc := &reqCtx{req: &req, lateReq: &req, cleared: cleared}
		return h.srv.grpcCheck(rc)([]byte(text))
	}
	bot := engine.ClientInfo{Bot: "Googlebot", Category: "search_engine", BotVerified: true}
	for _, c := range []struct {
		name    string
		client  engine.ClientInfo
		cleared bool
		text    string
		refused bool
	}{
		{"block", engine.ClientInfo{}, false, "bad", true},
		{"challenge", engine.ClientInfo{}, false, "odd", true},
		{"verified bot", bot, false, "bad", false},
		{"cleared", engine.ClientInfo{}, true, "odd", false},
		{"cleared, blocked", engine.ClientInfo{}, true, "bad", true},
	} {
		if err := check(c.client, c.cleared, c.text); errors.Is(err, errGRPCRefused) != c.refused {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// A compressed message longer than what is held is judged as far as it
// came decompressed, not refused for being cut short; its rest passes on,
// and the message after it is judged as one.
func TestGRPCFirstLongCompressed(t *testing.T) {
	var noise strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&noise, "%d,", i*7919%10007)
	}
	in := append(grpcCompressed(gzipped("start "+noise.String())), grpcFrame("next")...)
	var texts []string
	refused := false
	g := &grpcFirst{r: bytes.NewReader(in), max: 200, encoding: "gzip",
		check:  func(text []byte) error { texts = append(texts, string(text)); return nil },
		refuse: func(string) error { refused = true; return errGRPCRefused }}
	out, err := io.ReadAll(g)
	if err != nil || !bytes.Equal(out, in) || refused {
		t.Fatalf("passed on %d of %d bytes, refused %v: %v", len(out), len(in), refused, err)
	}
	if len(texts) != 2 || !strings.HasPrefix(texts[0], "start 0,") || !strings.HasSuffix(texts[1], "next") || len(texts[1]) != len(texts[0])+4 {
		t.Errorf("judged %q", texts)
	}
}
