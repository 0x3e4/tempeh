package api

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	evlog "github.com/0x3e4/tempeh/internal/events"
)

// streamOf opens the dashboard's live stream and returns its events as
// they come, "event data" a string, until the test ends.
func streamOf(t *testing.T, srv *httptest.Server, header http.Header) (*http.Response, <-chan string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/stream", nil)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	out := make(chan string, 16)
	if resp.StatusCode != 200 {
		close(out)
		return resp, out
	}
	go func() {
		defer close(out)
		sc := bufio.NewScanner(resp.Body)
		event := ""
		for sc.Scan() {
			switch line := sc.Text(); {
			case strings.HasPrefix(line, "event: "):
				event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				out <- event + " " + strings.TrimPrefix(line, "data: ")
			}
		}
	}()
	return resp, out
}

func next(t *testing.T, events <-chan string, want string) string {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatalf("the stream ended before %q", want)
			}
			if strings.HasPrefix(ev, want) {
				return ev
			}
		case <-deadline:
			t.Fatalf("no %q within 5 s", want)
		}
	}
}

// The live stream says ready, then what changed as it changes (a ban added,
// tempeh.yaml reloaded), and nothing of what it is now; an admin's kinds
// stay an admin's; streams are bounded; and a stream ends with its role.
func TestLiveStream(t *testing.T) {
	beat := liveBeat // short, so the stream checks its sign-in soon; set before any stream reads it
	liveBeat = 200 * time.Millisecond
	t.Cleanup(func() { liveBeat = beat }) // after every stream has closed
	e := setup(t)
	var cur atomic.Pointer[config.Config] // what a reload swaps
	cur.Store(e.a.Config())
	e.a.Config = cur.Load
	srv := httptest.NewServer(e.a.DashboardHandler())
	t.Cleanup(srv.Close) // after the streams close: Close waits for them
	resp, events := streamOf(t, srv, nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-store, no-transform" {
		t.Fatalf("stream: %d %v", resp.StatusCode, resp.Header)
	}
	next(t, events, "ready")

	if _, err := e.a.Edge.Bans.Add("ip", "198.51.100.77", "a test", time.Hour); err != nil {
		t.Fatal(err)
	}
	if ev := next(t, events, "change"); !strings.Contains(ev, `"bans"`) || strings.Contains(ev, "198.51.100.77") {
		t.Fatalf("after a ban: %s", ev)
	}
	// A new decision: the stream says so, and names no request.
	rec := evlog.Event{Request: engine.Request{ID: "live-1", Time: time.Now(), Path: "/secret-path", Headers: map[string]string{}}}
	e.a.Edge.Events.Record(rec)
	if ev := next(t, events, "change"); !strings.Contains(ev, `"decisions"`) || strings.Contains(ev, "secret-path") {
		t.Fatalf("after a decision: %s", ev)
	}
	cfg := *e.a.Config() // a reload makes a new config
	cur.Store(&cfg)
	if ev := next(t, events, "change"); !strings.Contains(ev, `"config"`) {
		t.Fatalf("after a reload: %s", ev)
	}

	// Too many for one person: the dashboard polls as before.
	for range maxStreamsPerUser - 1 {
		if r, _ := streamOf(t, srv, nil); r.StatusCode != 200 {
			t.Fatalf("stream within the bound: %d", r.StatusCode)
		}
	}
	if r, _ := streamOf(t, srv, nil); r.StatusCode != 503 || r.Header.Get("Retry-After") == "" {
		t.Fatalf("one stream too many: %d", r.StatusCode)
	}

	// A viewer hears of bans, not of tokens; and loses the stream with its role.
	c := *e.a.Config() // as a reload would: a new config, the old one left as it is
	c.Dashboard.UserHeader, c.Dashboard.GroupsHeader = "X-User", "X-Groups"
	c.Dashboard.Roles = config.Roles{Viewer: []string{"staff"}}
	cur.Store(&c)
	viewer := http.Header{"X-User": {"vera"}, "X-Groups": {"staff"}}
	_, ve := streamOf(t, srv, viewer)
	next(t, ve, "ready")
	e.a.tell([]string{"tokens", "bans"})
	if ev := next(t, ve, "change"); strings.Contains(ev, "tokens") || !strings.Contains(ev, "bans") {
		t.Fatalf("a viewer heard %s", ev)
	}
	gone := c
	gone.Dashboard.Roles = config.Roles{Viewer: []string{"others"}}
	cur.Store(&gone)
	next(t, ve, "signed-out")
}
