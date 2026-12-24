package cluster_test

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/redis"
)

// Redis takes no stream position before 1970: "everything" (the zero time)
// starts at the first entry.
func TestFrom(t *testing.T) {
	at := time.UnixMilli(1_700_000_000_123)
	for _, c := range []struct {
		t    time.Time
		want string
	}{
		{time.Time{}, "0"},
		{time.Unix(-1, 0), "0"},
		{time.UnixMilli(0), "0"},
		{at, "1700000000123"},
	} {
		if got := cluster.From(c.t); got != c.want {
			t.Errorf("From(%v) = %q, want %q", c.t, got, c.want)
		}
	}
}

// A worker without a kept day of statistics restores everything there is
// (since: the zero time), and goes on from there.
func TestEventsFromTheStart(t *testing.T) {
	ws, _ := workers(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ws[0].Run(ctx)
	open := func(c *cluster.Cluster) *events.Log {
		l, err := events.Open(events.Options{Path: filepath.Join(t.TempDir(), "events.jsonl"), Node: c.Node(), SampleAllowed: 1})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		l.ShareVia(c)
		return l
	}
	a, b := open(ws[0]), open(ws[1])
	// b starts before a recorded anything: nothing to restore, no error.
	if n, err := b.Restore(time.Time{}, nil); n != 0 || err != nil {
		t.Fatalf("b restored %d events from an empty stream: %v", n, err)
	}
	go b.Follow(ctx, 50*time.Millisecond, nil)
	a.Record(events.Event{Request: engine.Request{ID: "r1", Time: time.Now(), Path: "/one"}})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, ok := b.Get("r1"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("b never got a's decision")
		}
	}
	// One that starts later gets it from the stream.
	late := open(ws[1])
	if n, err := late.Restore(time.Time{}, nil); n != 1 || err != nil {
		t.Errorf("a worker starting later restored %d events, want 1 (%v)", n, err)
	}
}

// A stream that cannot be read is said once, not at every try, and again
// when it stops working a second time.
func TestFollowSaysAFailedRead(t *testing.T) {
	var broken atomic.Bool
	broken.Store(true)
	url := errorRedis(t, func(cmd string) string {
		if cmd == "XRANGE" && !broken.Load() {
			return "*0\r\n"
		}
		return "-ERR Invalid stream ID specified as stream command argument\r\n"
	})
	cl, err := cluster.New(cluster.Options{Redis: redis.Options{URL: url, Timeout: time.Second}, Node: "a", Sync: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	l, err := events.Open(events.Options{Node: "a"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.ShareVia(cl)
	var out lockedBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	defer slog.SetDefault(old)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.Follow(ctx, 5*time.Millisecond, nil)
	said := func() int { return strings.Count(out.String(), "decisions cannot be read") }
	time.Sleep(150 * time.Millisecond)
	if n := said(); n != 1 {
		t.Errorf("a failing stream was said %d times, want once:\n%s", n, out.String())
	}
	broken.Store(false)
	time.Sleep(100 * time.Millisecond)
	broken.Store(true)
	time.Sleep(150 * time.Millisecond)
	if n := said(); n != 2 {
		t.Errorf("failing, working and failing again was said %d times, want 2:\n%s", n, out.String())
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
