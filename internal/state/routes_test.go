package state

import (
	"path/filepath"
	"testing"
	"time"
)

// A route replaces the one for its host, survives a restart and goes again.
func TestRoutes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "routes.json")
	a, _ := NewRoutes(file)
	gen := a.Gen()
	if err := a.Set(RouteEntry{Host: "ext.example.net", Upstream: "https://one.example.org", Added: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if a.Gen() == gen {
		t.Fatal("a change kept the generation")
	}
	a.Set(RouteEntry{Host: "ext.example.net", Upstream: "https://two.example.org", Added: time.Now()})
	b, _ := NewRoutes(file)
	if l := b.List(); len(l) != 1 || l[0].Upstream != "https://two.example.org" {
		t.Fatalf("after a restart: %+v", l)
	}
	if ok, err := b.Remove("ext.example.net"); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	a.Refresh()
	if len(a.Snapshot()) != 0 {
		t.Fatal("the other worker kept it")
	}
}
