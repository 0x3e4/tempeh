package edge

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/0x3e4/tempeh/internal/certs"
)

// HTTP/3 goes through the same decisions as HTTP/1.1 and HTTP/2, with the
// JA4 of the QUIC handshake (q…); HTTPS answers announce it.
func TestHTTP3(t *testing.T) {
	h := newHarness(t, "")
	cert, err := SelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Certs = certs.Static(cert, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.srv.cfg.Listen.HTTPS = "127.0.0.1:0"
	h.srv.cfg.Listen.HTTP3Retry = 1000
	h3, err := h.srv.listenHTTP3()
	if err != nil {
		t.Fatal(err)
	}
	go h3.serve()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		h3.shutdown(ctx)
	}()
	addr := h3.ln.Addr().String()
	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.Close()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	req, _ := http.NewRequest("GET", "https://"+addr+"/page?x=1", nil)
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept-Language", "en")
	// The headers Chrome sends, so only the handshake gives it away.
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Ch-Ua", `"Chromium";v="141"`)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	resp, ev := h.do(client, req)
	tl := ev.Request.TLS
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 3 || ev.Request.Proto != "HTTP/3.0" {
		t.Fatalf("answer: %d HTTP/%d, recorded %s: %s %s", resp.StatusCode, resp.ProtoMajor, ev.Request.Proto, ev.Decision.Reason, rules(ev))
	}
	if !tl.Present || !strings.HasPrefix(tl.JA4, "q13") || tl.ALPN != "h3" || ev.Request.Client.UATLSMismatch == false {
		t.Errorf("tls info over QUIC: %+v (ua_tls_mismatch %v)", tl, ev.Request.Client.UATLSMismatch)
	}
	if tl.Group == "" || tl.PQ != strings.Contains(tl.Group, "MLKEM") {
		t.Errorf("key exchange over QUIC: %q pq %v", tl.Group, tl.PQ)
	}
	// The hello's groups are read over QUIC too: a client that offers
	// ML-KEM (Go's default) is one that offered it, as over TCP.
	if !tl.PQ || !tl.PQOffered {
		t.Errorf("post-quantum over QUIC: pq %v offered %v", tl.PQ, tl.PQOffered)
	}
	if ev.Request.ClientIP != "127.0.0.1" || h.lastHdr.Get("X-Real-IP") != "127.0.0.1" {
		t.Errorf("client %q, upstream saw %q", ev.Request.ClientIP, h.lastHdr.Get("X-Real-IP"))
	}
	// A rule's block holds over HTTP/3 as over TCP.
	req, _ = http.NewRequest("GET", "https://"+addr+"/.git/config", nil)
	req.Header.Set("User-Agent", browserUA)
	if resp, ev := h.do(client, req); resp.StatusCode != http.StatusForbidden || findMatch(ev, "sensitive-files") == nil {
		t.Errorf("blocked over HTTP/3: %d %s", resp.StatusCode, rules(ev))
	}
}

func TestAltSvc(t *testing.T) {
	if got := altSvc(443); got != `h3=":443"; ma=86400` {
		t.Errorf("alt-svc %q", got)
	}
	h := newHarness(t, "")
	h.srv.altSvc.Store(altSvc(443))
	ts := httptest.NewTLSServer(h.srv)
	defer ts.Close()
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("User-Agent", browserUA)
	if resp, _ := h.do(ts.Client(), req); resp.Header.Get("Alt-Svc") != `h3=":443"; ma=86400` {
		t.Errorf("HTTPS answer: Alt-Svc %q", resp.Header.Get("Alt-Svc"))
	}
	if resp, _ := h.get("/", map[string]string{"User-Agent": browserUA}); resp.Header.Get("Alt-Svc") != "" {
		t.Error("a plain HTTP answer announces HTTP/3")
	}
}

// With listen.http3_retry 0, every client proves its address first (a
// Retry), which quic-go clients do on their own.
func TestHTTP3Retry(t *testing.T) {
	h := newHarness(t, "")
	cert, err := SelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Certs = certs.Static(cert, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.srv.cfg.Listen.HTTPS = "127.0.0.1:0"
	h.srv.cfg.Listen.HTTP3Retry = 0
	h3, err := h.srv.listenHTTP3()
	if err != nil {
		t.Fatal(err)
	}
	go h3.serve()
	defer h3.shutdown(context.Background())
	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.Close()
	req, _ := http.NewRequest("GET", "https://"+h3.ln.Addr().String()+"/", nil)
	req.Header.Set("User-Agent", "curl/8.5.0")
	if resp, _ := h.do(&http.Client{Transport: tr, Timeout: 5 * time.Second}, req); resp.ProtoMajor != 3 {
		t.Errorf("HTTP/%d", resp.ProtoMajor)
	}
}

// tls.require_post_quantum holds over HTTP/3 as over TCP: a classical
// QUIC client of such a host is refused in the handshake.
func TestHTTP3RequirePostQuantum(t *testing.T) {
	h := newHarness(t, "")
	cert, err := SelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Certs = certs.Static(cert, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.srv.cfg.Listen.HTTPS = "127.0.0.1:0"
	h.srv.cfg.Listen.HTTP3Retry = 1000
	h.srv.pq.set([]string{"secure.example.com"})
	h3, err := h.srv.listenHTTP3()
	if err != nil {
		t.Fatal(err)
	}
	go h3.serve()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		h3.shutdown(ctx)
	}()
	addr := h3.ln.Addr().String()
	get := func(name string, curves []tls.CurveID) error {
		t.Helper()
		tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: name, CurvePreferences: curves}}
		defer tr.Close()
		req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
		req.Host = name
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get("secure.example.com", nil); err != nil {
		t.Errorf("post-quantum client refused: %v", err)
	}
	if err := get("secure.example.com", []tls.CurveID{tls.X25519}); err == nil {
		t.Error("classical client let in")
	}
	if err := get("other.example.com", []tls.CurveID{tls.X25519}); err != nil {
		t.Errorf("a host that requires nothing refused: %v", err)
	}
	if n := h.srv.pq.refused.Load(); n != 1 {
		t.Errorf("refused %d", n)
	}
}
