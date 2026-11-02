package state

import (
	"path/filepath"
	"testing"
	"time"
)

// Two workers on one file: what one adds or removes, the other serves
// after its next refresh, and a restart keeps it.
func TestHostsShared(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hosts.json")
	a, err := NewHosts(file)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewHosts(file)
	now := time.Now()
	if err := a.Add(HostEntry{Name: "shop.example.com", By: "alice", Added: now}, HostEntry{Name: "*.example.org", By: "alice", Added: now}); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got := b.Names(); len(got) != 2 || got[0] != "*.example.org" || got[1] != "shop.example.com" {
		t.Fatalf("the other worker: %v", got)
	}
	// Added again: who added it first and when stays.
	b.Add(HostEntry{Name: "shop.example.com", By: "bob", Added: now.Add(time.Hour)})
	if l := b.List(); l[1].By != "alice" {
		t.Fatalf("re-added: %+v", l[1])
	}
	if ok, err := b.Remove("*.example.org"); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if ok, _ := b.Remove("nope.example"); ok {
		t.Fatal("removed a name that was not there")
	}
	a.Refresh()
	again, _ := NewHosts(file)
	for _, h := range []*Hosts{a, again} {
		if got := h.Names(); len(got) != 1 || got[0] != "shop.example.com" {
			t.Fatalf("after the removal: %v", got)
		}
	}
	var none *Hosts
	if none.Names() != nil {
		t.Fatal("a nil store has names")
	}
}

func TestHostsBounded(t *testing.T) {
	h, _ := NewHosts("")
	many := make([]HostEntry, maxHosts+1)
	for i := range many {
		many[i] = HostEntry{Name: "h" + string(rune('a'+i%26)) + time.Duration(i).String() + ".example"}
	}
	if err := h.Add(many...); err == nil || len(h.Names()) != 0 {
		t.Fatalf("%d names taken: %v", len(h.Names()), err)
	}
}
