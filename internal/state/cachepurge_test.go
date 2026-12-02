package state

import (
	"path/filepath"
	"testing"
	"time"
)

func TestCachePurges(t *testing.T) {
	c, err := NewCachePurges(filepath.Join(t.TempDir(), "cache-purges.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	for _, bad := range []CachePurge{{}, {Host: "a b"}, {Host: "example.com", Path: "assets"}, {Host: "a/b"}} {
		if _, err := c.Add(bad); err != ErrPurge {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	p, err := c.Add(CachePurge{Host: "www.example.com", Path: "/assets/", By: "ops"})
	if err != nil || p.ID == "" || !p.At.Equal(now) {
		t.Fatalf("%+v %v", p, err)
	}
	if l := c.List(); len(l) != 1 || l[0].ID != p.ID {
		t.Fatalf("list %+v", l)
	}
	// Read back by another worker on the same file.
	other, err := NewCachePurges(c.r.file)
	if err != nil {
		t.Fatal(err)
	}
	other.now = c.now
	if len(other.List()) != 1 {
		t.Fatalf("other worker: %v %+v", err, other.List())
	}
	// An hour on, the old one goes with the next.
	now = now.Add(61 * time.Minute)
	if _, err := c.Add(CachePurge{Host: "*"}); err != nil {
		t.Fatal(err)
	}
	if l := c.List(); len(l) != 1 || l[0].Host != "*" || len(c.r.Snapshot()) != 1 {
		t.Fatalf("after an hour %+v", c.r.Snapshot())
	}
}

// Past the bound in an hour, the oldest purges go: a purge never fails for
// the purges before it.
func TestCachePurgesFull(t *testing.T) {
	c, _ := NewCachePurges("")
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { now = now.Add(time.Millisecond); return now }
	var first string
	for i := range maxCachePurges + 5 {
		p, err := c.Add(CachePurge{Host: "example.com"})
		if err != nil {
			t.Fatalf("purge %d: %v", i, err)
		}
		if i == 0 {
			first = p.ID
		}
	}
	if n := len(c.r.Snapshot()); n != maxCachePurges {
		t.Errorf("%d kept", n)
	}
	if _, ok := c.r.Snapshot()[first]; ok {
		t.Error("the oldest stayed")
	}
}
