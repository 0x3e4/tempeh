package edge

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

// On SIGTERM a worker drains: it answers for listen.drain, closing every
// connection after the answer, and only then closes its listeners.
func TestRunDrains(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	h := newHarness(t, "listen: {http: \""+addr+"\", drain: 400ms}\n")
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.srv.Run(ctx) }()
	get := func() (*http.Response, error) {
		req, _ := http.NewRequest("GET", "http://"+addr+"/", nil)
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		return (&http.Client{Timeout: 2 * time.Second}).Do(req)
	}
	for i := 0; ; i++ {
		resp, err := get()
		if err == nil {
			if resp.Close || h.srv.Draining() {
				t.Fatal("closing connections before the drain")
			}
			resp.Body.Close()
			break
		}
		if i > 100 {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	stop()
	time.Sleep(100 * time.Millisecond)
	resp, err := get()
	if err != nil {
		t.Fatalf("draining: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !resp.Close || !h.srv.Draining() {
		t.Fatalf("draining: %d, close %v, draining %v", resp.StatusCode, resp.Close, h.srv.Draining())
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("still running after the drain")
	}
	if _, err := get(); err == nil {
		t.Fatal("still answering after the drain")
	}
}
