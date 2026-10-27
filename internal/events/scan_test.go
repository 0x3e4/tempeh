package events

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

func TestScan(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	now := time.Now().UTC()
	ev := func(id string, age time.Duration) Event {
		return Event{Request: engine.Request{ID: id, Time: now.Add(-age), Headers: map[string]string{}}}
	}
	a, err := Open(Options{Path: path, Node: "a"})
	if err != nil {
		t.Fatal(err)
	}
	a.Record(ev("a-new", time.Minute))
	a.Record(ev("a-old", 3*time.Hour))
	a.Close()
	b, _ := Open(Options{Path: path, Node: "b"})
	b.Record(ev("b-new", time.Second))
	b.Close()
	// A rotated file, and a line a worker is still writing.
	r, _ := Open(Options{Path: filepath.Join(dir, "x.jsonl")})
	r.Record(ev("a-rotated", 30*time.Minute))
	r.Close()
	os.Rename(filepath.Join(dir, "x.jsonl"), filepath.Join(dir, "events.a.jsonl.1"))
	f, _ := os.OpenFile(filepath.Join(dir, "events.b.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"request":{"id":"half`)
	f.Close()

	l, _ := Open(Options{Path: path, Node: "a"})
	defer l.Close()
	var ids []string
	n, err := l.Scan(context.Background(), now.Add(-time.Hour), func(e *Event) bool { ids = append(ids, e.Request.ID); return true })
	sort.Strings(ids)
	if err != nil || n != 3 || len(ids) != 3 || ids[0] != "a-new" || ids[1] != "a-rotated" || ids[2] != "b-new" {
		t.Fatalf("scan: %d %v %v", n, ids, err)
	}
	n, _ = l.Scan(context.Background(), now.Add(-time.Hour), func(*Event) bool { return false })
	if n != 1 {
		t.Errorf("stopping: %d", n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := l.Scan(ctx, now.Add(-time.Hour), func(*Event) bool { return true }); err == nil {
		t.Error("a cancelled scan went on")
	}
}
