package state

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// Regression: a revoked token never comes back when the file and the store
// are put together, neither on a worker that started while Redis was down
// nor after Redis lost its data and a worker with an older file restarts.
func TestTokensRevocationSurvivesSharing(t *testing.T) {
	now := time.Now()
	token, id, hash := NewToken()
	entry := TokenEntry{ID: id, Name: "former operator", Role: "admin", Hash: hash, Added: now}

	// A worker that started before Redis answered refuses the removal
	// instead of making it in its file alone.
	dir := t.TempDir()
	pre, err := NewTokens(filepath.Join(dir, "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pre.Add(entry); err != nil {
		t.Fatal(err)
	}
	st := &memStore{m: map[string]string{}}
	a, _ := NewTokens(filepath.Join(dir, "tokens.json"))
	if err := a.Share(st); err != nil {
		t.Fatal(err)
	}
	b, _ := NewTokens(filepath.Join(t.TempDir(), "tokens.json")) // another host's file
	if err := b.Add(entry); err != nil {
		t.Fatal(err)
	}
	b.Pend()
	if _, err := b.Remove(id); !errors.Is(err, ErrNotShared) {
		t.Fatalf("removal while not shared: %v", err)
	}
	if err := b.Share(st); err != nil {
		t.Fatal(err)
	}
	if ok, err := b.Remove(id); !ok || err != nil {
		t.Fatalf("removal once shared: %v %v", ok, err)
	}
	if err := a.Refresh(); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Match(token, now); ok {
		t.Error("worker A still accepts the revoked token")
	}
	if _, ok := b.Match(token, now); ok {
		t.Error("worker B still accepts the revoked token")
	}

	// Store mode keeps the file current, and a store that lost its data
	// gets the running workers' table back, not a restarted worker's.
	dir = t.TempDir()
	file := filepath.Join(dir, "tokens.json")
	pre, _ = NewTokens(file)
	if err := pre.Add(entry); err != nil {
		t.Fatal(err)
	}
	st = &memStore{m: map[string]string{}}
	w1, _ := NewTokens(file)
	w2, _ := NewTokens(file)
	if err := w1.Share(st); err != nil {
		t.Fatal(err)
	}
	if err := w2.Share(st); err != nil {
		t.Fatal(err)
	}
	if ok, err := w1.Remove(id); !ok || err != nil {
		t.Fatalf("removal in store mode: %v %v", ok, err)
	}
	if again, _ := NewTokens(file); len(again.List()) != 0 {
		t.Errorf("the file still holds the revoked token: %+v", again.List())
	}
	// Every worker picks up the removal within cluster.sync. (One that
	// has not yet when Redis loses its data gives the store its older
	// table: that window stays, short of keeping tombstones.)
	if err := w2.Refresh(); err != nil {
		t.Fatal(err)
	}
	st.m, st.ver = map[string]string{}, 0 // Redis restarted without its data
	if err := w2.Refresh(); err != nil {
		t.Fatal(err)
	}
	w1, _ = NewTokens(file) // a worker restarts and seeds from its file
	if err := w1.Share(st); err != nil {
		t.Fatal(err)
	}
	if _, ok := w1.Match(token, now); ok {
		t.Error("restarted worker accepts the revoked token")
	}
	if _, there := st.m[id]; there {
		t.Error("the store holds the revoked token again")
	}

	// A store that lost its data is refilled from a running worker.
	other, id2, hash2 := NewToken()
	if err := w2.Add(TokenEntry{ID: id2, Name: "grafana", Role: "viewer", Hash: hash2, Added: now}); err != nil {
		t.Fatal(err)
	}
	st.m, st.ver = map[string]string{}, 0
	if err := w2.Refresh(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w2.Match(other, now); !ok {
		t.Error("a store that lost its data emptied the running worker's tokens")
	}
	if _, there := st.m[id2]; !there {
		t.Error("the running worker did not give the store its tokens back")
	}
}

// The same for bypasses: a removed bypass stays removed.
func TestBypassRemovalSurvivesSharing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bypass.json")
	b1, err := NewBypasses(file)
	if err != nil {
		t.Fatal(err)
	}
	bypass := Bypass{Host: "shop.example.com", Until: time.Now().Add(time.Hour), Reason: "maintenance", Created: time.Now()}
	if err := b1.Set(bypass); err != nil {
		t.Fatal(err)
	}
	st := &memStore{m: map[string]string{}}
	if err := b1.Share(st); err != nil {
		t.Fatal(err)
	}
	if ok, err := b1.Remove("shop.example.com"); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	st.m, st.ver = map[string]string{}, 0
	b2, _ := NewBypasses(file) // restarts and seeds from its file
	if err := b2.Share(st); err != nil {
		t.Fatal(err)
	}
	if _, on := b2.Active("shop.example.com"); on {
		t.Error("the removed bypass came back")
	}

	b3, _ := NewBypasses(filepath.Join(t.TempDir(), "bypass.json"))
	b3.Pend()
	if err := b3.Set(bypass); !errors.Is(err, ErrNotShared) {
		t.Errorf("bypass added while not shared: %v", err)
	}
}
