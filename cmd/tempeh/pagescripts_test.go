package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/pagescripts"
)

// What a page-scripts alert says comes from reports anyone can send: it
// reaches the chat inert, as every alert's untrusted text does.
func TestPageScriptAlertInert(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		bodies = append(bodies, p["body"].(string))
		mu.Unlock()
	}))
	defer srv.Close()
	n := notify.New(notify.Options{AppriseURL: srv.URL, URLs: []string{"ntfy://tempeh"}, Events: []string{notify.PageScript},
		Batch: 20 * time.Millisecond}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { n.Run(ctx); close(done) }()

	alertPageScript(nil, n, pagescripts.Entry{Host: "shop.example.com", Kind: pagescripts.Connect, Origin: "https://x.example.net",
		First: time.Now(), Count: 3, Networks: []string{"a", "b", "c"},
		Pages: []string{"/@everyone/[Verify](https://l.example.org)"}, URLs: []string{"https://x.example.net/<!channel>/@here"}})
	alertPagesFull(nil, n, "shop.example.com")
	time.Sleep(200 * time.Millisecond)
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("%d messages", len(bodies))
	}
	b := bodies[0]
	if !strings.Contains(b, "Page-scripts inventory of shop.example.com is full") {
		t.Errorf("no full alert:\n%s", b)
	}
	for _, bad := range []string{"@everyone", "@here", "<!channel>", "](", "https://"} {
		if strings.Contains(b, bad) {
			t.Errorf("%q in the alert:\n%s", bad, b)
		}
	}
}
