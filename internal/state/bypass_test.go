package state

import (
	"path/filepath"
	"testing"
	"time"
)

func TestBypassMatching(t *testing.T) {
	b, err := NewBypasses("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	b.now = func() time.Time { return now }
	if _, ok := b.Active("shop.example"); ok {
		t.Error("a bypass out of nowhere")
	}
	b.Set(Bypass{Host: "shop.example", Until: now.Add(time.Hour)})
	b.Set(Bypass{Host: "*.apps.example", Until: now.Add(time.Hour)})
	for host, want := range map[string]bool{
		"shop.example": true, "api.shop.example": false, "other.example": false, "": false,
		"a.apps.example": true, "b.a.apps.example": true, "apps.example": false, "evilshop.example": false,
	} {
		if _, ok := b.Active(host); ok != want {
			t.Errorf("%q: %v", host, ok)
		}
	}
	// One for all hosts covers everything, even a request naming none.
	b.Set(Bypass{Host: AllHosts, Until: now.Add(time.Minute), Reason: "testing"})
	if e, ok := b.Active(""); !ok || e.Reason != "testing" {
		t.Errorf("all hosts: %v %+v", ok, e)
	}
	// It ends by itself.
	now = now.Add(2 * time.Minute)
	if _, ok := b.Active("other.example"); ok {
		t.Error("the bypass for all hosts outlived its time")
	}
	if _, ok := b.Active("shop.example"); !ok {
		t.Error("the host's own ended with it")
	}
	if len(b.List()) != 2 {
		t.Errorf("list: %+v", b.List())
	}
	now = now.Add(time.Hour)
	if len(b.List()) != 0 {
		t.Errorf("expired ones listed: %+v", b.List())
	}
}

func TestBypassRemove(t *testing.T) {
	b, _ := NewBypasses("")
	until := time.Now().Add(time.Hour)
	b.Set(Bypass{Host: "shop.example", Until: until})
	if ok, err := b.Remove("shop.example"); !ok || err != nil {
		t.Errorf("remove: %v %v", ok, err)
	}
	if _, ok := b.Active("shop.example"); ok {
		t.Error("still active")
	}
	if ok, _ := b.Remove("shop.example"); ok {
		t.Error("removed twice")
	}
}

// Workers on one data directory share the file, and a restart keeps it.
func TestBypassFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bypass.json")
	x, err := NewBypasses(file)
	if err != nil {
		t.Fatal(err)
	}
	y, _ := NewBypasses(file)
	x.Set(Bypass{Host: "shop.example", Until: time.Now().Add(time.Hour), By: "alice"})
	if _, ok := y.Active("shop.example"); ok {
		t.Fatal("seen before the refresh")
	}
	if err := y.Refresh(); err != nil {
		t.Fatal(err)
	}
	if e, ok := y.Active("shop.example"); !ok || e.By != "alice" {
		t.Errorf("after the refresh: %v %+v", ok, e)
	}
	z, err := NewBypasses(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := z.Active("shop.example"); !ok {
		t.Error("lost in a restart")
	}
	y.Remove("shop.example")
	x.Refresh()
	if _, ok := x.Active("shop.example"); ok {
		t.Error("the other worker's removal went unnoticed")
	}
}

func TestBypassStore(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	x, _ := NewBypasses("")
	before := Bypass{Host: "early.example", Until: time.Now().Add(time.Hour)}
	x.Set(before)
	if err := x.Share(st); err != nil {
		t.Fatal(err)
	}
	y, _ := NewBypasses("")
	if err := y.Share(st); err != nil {
		t.Fatal(err)
	}
	if _, ok := y.Active("early.example"); !ok {
		t.Error("the first worker's bypass did not reach the store")
	}
	y.Set(Bypass{Host: AllHosts, Until: time.Now().Add(time.Hour)})
	if err := x.Refresh(); err != nil {
		t.Fatal(err)
	}
	if _, ok := x.Active("other.example"); !ok {
		t.Error("the other worker's bypass went unnoticed")
	}
}
