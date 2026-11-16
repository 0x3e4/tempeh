package notify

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
)

type fakeApprise struct {
	mu    sync.Mutex
	got   []map[string]any
	paths []string
	auth  []string
	code  int
}

func (f *fakeApprise) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var p map[string]any
	json.NewDecoder(r.Body).Decode(&p)
	user, pass, _ := r.BasicAuth()
	f.mu.Lock()
	f.got = append(f.got, p)
	f.paths = append(f.paths, r.URL.Path)
	f.auth = append(f.auth, user+":"+pass)
	code := f.code
	f.mu.Unlock()
	if code == 0 {
		code = 200
	}
	w.WriteHeader(code)
}

func (f *fakeApprise) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.got)
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestDisabled(t *testing.T) {
	var n *Notifier = New(Options{}, quiet())
	n.Notify(Event{Kind: Escalation}) // must not panic
	if n.Enabled(Escalation) {
		t.Fatal("nil notifier enabled")
	}
}

func TestBatchingStateless(t *testing.T) {
	fa := &fakeApprise{}
	srv := httptest.NewServer(fa)
	defer srv.Close()
	u := strings.Replace(srv.URL, "http://", "http://user:secret@", 1)
	n := New(Options{AppriseURL: u, URLs: []string{"ntfy://tempeh", "discord://id/token"},
		Events: []string{Escalation, AttackStart}, Batch: 100 * time.Millisecond}, quiet())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { n.Run(ctx); close(done) }()

	n.Notify(Event{Kind: Escalation, Severity: Warning, Title: "kernel block 203.0.113.9/32", Lines: []string{"reputation 310"}})
	n.Notify(Event{Kind: Escalation, Severity: Warning, Title: "kernel block 198.51.100.4/32"})
	n.Notify(Event{Kind: AttackStart, Severity: Warning, Title: "attack started"})
	n.Notify(Event{Kind: Ban, Severity: Info, Title: "not selected"}) // not in Events
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done

	if fa.count() != 1 {
		t.Fatalf("expected one batched message, got %d", fa.count())
	}
	p := fa.got[0]
	if fa.paths[0] != "/notify/" || p["urls"] != "ntfy://tempeh discord://id/token" || fa.auth[0] != "user:secret" {
		t.Errorf("request: path %s urls %v auth %s", fa.paths[0], p["urls"], fa.auth[0])
	}
	if p["title"] != "tempeh: 2× escalation, 1× attack" || p["type"] != "warning" || p["format"] != "text" {
		t.Errorf("payload %v", p)
	}
	if body := p["body"].(string); !strings.Contains(body, "• kernel block 203.0.113.9/32\n  reputation 310") || strings.Contains(body, "not selected") {
		t.Errorf("body:\n%s", body)
	}
}

func TestKeyedAndFailure(t *testing.T) {
	fa := &fakeApprise{code: 424}
	srv := httptest.NewServer(fa)
	defer srv.Close()
	n := New(Options{AppriseURL: srv.URL, Key: "tempeh", Tag: "security", Events: []string{ReloadError}, Batch: 10 * time.Millisecond}, quiet())
	n.deliver(context.Background(), []Event{{Kind: ReloadError, Severity: Failure, Title: "reload failed"}})
	// 424 (partial failure) must not be retried: that would duplicate messages.
	if fa.count() != 1 || fa.paths[0] != "/notify/tempeh" || fa.got[0]["tag"] != "security" || fa.got[0]["urls"] != nil {
		t.Errorf("keyed request: %d sent, %v %v", fa.count(), fa.paths, fa.got)
	}
	if n.Failed.Load() != 1 {
		t.Errorf("failure not counted")
	}
}

// Regression: chat services render "plain text" as markup, so attacker
// text must not form masked links, auto-links or mentions.
func TestUntrustedLinks(t *testing.T) {
	for _, in := range []string{
		"[Review this incident](https://tempeh-login.evil.example)",
		"see https://evil.example/x",
		"![img](http://evil/x.png)",
	} {
		out := Untrusted(in, 200)
		if strings.ContainsAny(out, "[]") || strings.Contains(out, "://") {
			t.Errorf("link markup survived: %q -> %q", in, out)
		}
	}
}

func TestPath(t *testing.T) {
	out := Path("/evil.example/[x](https://e)?token=secret\n", 100)
	if strings.ContainsAny(out, "[]()?:\n") || strings.Contains(out, "evil.example") || strings.Contains(out, "token=secret") && strings.Contains(out, "?") {
		t.Errorf("path not inert: %q", out)
	}
	if got := Path("/api/v1/items-2_x", 100); got != "/api/v1/items-2_x" {
		t.Errorf("ordinary path changed: %q", got)
	}
}

func TestUntrusted(t *testing.T) {
	in := "/x?@everyone\n<!channel> <https://evil|click> \x1b[31m" + strings.Repeat("a", 300)
	out := Untrusted(in, 80)
	if strings.Contains(out, "@everyone") || strings.ContainsAny(out, "\n<>\x1b") || len([]rune(out)) > 81 {
		t.Errorf("not neutralized: %q", out)
	}
}

func TestAttackDetection(t *testing.T) {
	st := &attackState{threshold: 100}
	now := time.Unix(1_700_000_000, 0)
	sum := func() []string { return []string{"top client 203.0.113.9"} }
	if ev := st.step(now, 50, sum); ev != nil {
		t.Fatal("below threshold")
	}
	ev := st.step(now.Add(time.Minute), 500, sum)
	if ev == nil || ev.Kind != AttackStart || !strings.Contains(strings.Join(ev.Lines, "|"), "top client") {
		t.Fatalf("start: %+v", ev)
	}
	// Still busy, then dips (but above half), then quiet for 5 minutes.
	for i, n := range []uint64{800, 60, 10, 10, 10, 10} {
		if ev := st.step(now.Add(time.Duration(i+2)*time.Minute), n, sum); ev != nil {
			t.Fatalf("minute %d: premature %+v", i, ev)
		}
	}
	ev = st.step(now.Add(8*time.Minute), 0, sum)
	if ev == nil || ev.Kind != AttackEnd || !strings.Contains(ev.Lines[0], "peak 800") {
		t.Fatalf("end: %+v", ev)
	}
}

// The options change while it runs: off at first, on with a server, off
// again; a test message goes out at once, and the last delivery and the
// last failure are kept without the URL, which may hold credentials.
func TestConfigureAndTest(t *testing.T) {
	fa := &fakeApprise{}
	srv := httptest.NewServer(fa)
	defer srv.Close()
	n := New(Options{Events: []string{Ban}}, quiet())
	if n.Enabled(Ban) || n.Test(context.Background(), "") == nil {
		t.Fatal("without a server: enabled, or a test sent")
	}
	n.Configure(Options{AppriseURL: srv.URL, URLs: []string{"ntfy://tempeh"}, Events: []string{Ban}})
	if !n.Enabled(Ban) || n.Enabled(Escalation) {
		t.Fatal("configured: the events chosen, and only those")
	}
	if err := n.Test(context.Background(), "alice"); err != nil || fa.count() != 1 || n.LastSent().IsZero() {
		t.Fatalf("test: %v, %d sent, last %v", err, fa.count(), n.LastSent())
	}
	if body := fa.got[0]["body"].(string); !strings.Contains(body, "by alice") || fa.got[0]["urls"] != "ntfy://tempeh" {
		t.Errorf("test message: %v", fa.got[0])
	}

	// A server that does not answer: the failure says why, without the
	// password or the key the URL holds.
	n.Configure(Options{AppriseURL: "http://user:hunter2@127.0.0.1:1", Key: "secretkey", Events: []string{Ban}, Timeout: time.Second})
	err := n.Test(context.Background(), "")
	if f := n.LastFailure(); err == nil || f == nil || strings.Contains(f.Err, "hunter2") || strings.Contains(f.Err, "secretkey") {
		t.Errorf("failure: %v, %+v", err, f)
	}
	// Never the cloud's metadata, whatever the dashboard set.
	n.Configure(Options{AppriseURL: "http://169.254.169.254/", Events: []string{Ban}})
	if err := n.Test(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Errorf("metadata: %v", err)
	}
	n.Configure(Options{Events: []string{Ban}})
	if n.Enabled(Ban) {
		t.Error("off again, yet enabled")
	}
}

func TestRetriesServerErrors(t *testing.T) {
	fa := &fakeApprise{code: 503}
	srv := httptest.NewServer(fa)
	defer srv.Close()
	n := New(Options{AppriseURL: srv.URL, Events: []string{Ban}}, quiet())
	n.retryDelay = time.Millisecond
	n.deliver(context.Background(), []Event{{Kind: Ban, Title: "x"}})
	if fa.count() != 2 || n.Failed.Load() != 1 {
		t.Errorf("503 should be retried once: %d requests, %d failed", fa.count(), n.Failed.Load())
	}
}
