package edge

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/0x3e4/tempeh/internal/certs"
)

// Regression: over HTTP/3 limits.read_timeout (1s here) did not hold, so a
// body that paused past timeout.response (2s) and then completed marked
// both healthy addresses down, on a config where TCP would have cut it off.
func TestHTTP3StalledBodyKeepsAddresses(t *testing.T) {
	a, b := countedServer(t), countedServer(t)
	h := newHarness(t, `limits: {buffer_body: 1024, read_timeout: 1s}
backends:
  app: {upstream: [`+a.URL+`, `+b.URL+`], timeout: {response: 2s}}
routes:
  shop.example.com:
    - {name: app, backend: app}
`)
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
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	for range 2 {
		pr, pw := io.Pipe()
		go func() {
			pw.Write([]byte(strings.Repeat("x", 2000)))
			time.Sleep(3 * time.Second)
			pw.Write([]byte(strings.Repeat("y", 2000)))
			pw.Close()
		}()
		req, _ := http.NewRequest("POST", "https://"+addr+"/upload", pr)
		req.Host = "shop.example.com"
		req.ContentLength = 4000
		req.Header.Set("User-Agent", "example-sync-client/1.0")
		req.Header.Set("Accept-Language", "en")
		req.Header.Set("Content-Type", "text/plain")
		resp, err := client.Do(req)
		if err != nil {
			t.Logf("err %v", err)
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Errorf("a body that stalled past limits.read_timeout was taken over HTTP/%d", resp.ProtoMajor)
		}
		ev := h.srv.Events.Recent(1, nil)[0]
		t.Logf("reason %s %s", ev.Decision.Reason, rules(ev))
	}
	for _, ru := range h.srv.routes().routedUpstreams() {
		for _, tg := range ru.targets {
			if tg.out(time.Now().UnixNano()) {
				t.Errorf("healthy address %s left out over HTTP/3: %s", tg.url, *tg.why.Load())
			}
		}
	}
}
