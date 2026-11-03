package state

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSharesOneViewAcrossWorkers(t *testing.T) {
	file := filepath.Join(t.TempDir(), "shares.json")
	a, err := NewShares(file)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewShares(file) // another worker on the same /data
	hash := strings.Repeat("ab", 32)
	now := time.Now()
	if err := a.Add(hash, ShareEntry{Event: "r1", Host: "shop.example.com", Views: 1, Created: now, Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Peek(hash); ok {
		t.Fatal("b knew the link before a refresh")
	}
	e, ok, err := b.View(hash) // refreshes: the link was made on a
	if err != nil || !ok || e.Viewed != 1 || e.Left() != 0 {
		t.Fatalf("first view on b: %+v %v %v", e, ok, err)
	}
	if _, ok, _ := a.View(hash); ok {
		t.Fatal("a showed a one-time link a second time")
	}
	if _, ok := a.Peek(hash); ok {
		t.Fatal("a used-up link still opens")
	}
	if l := a.List(); len(l) != 1 || l[0].ID != hash[:ShareIDLen] || l[0].Viewed != 1 {
		t.Fatalf("list %+v", l) // used up, not yet expired: still listed
	}
}

func TestSharesExpireAndWithdraw(t *testing.T) {
	s, _ := NewShares("")
	now := time.Now()
	s.now = func() time.Time { return now }
	open, old := strings.Repeat("1", 64), strings.Repeat("2", 64)
	s.Add(old, ShareEntry{Views: 0, Created: now, Expires: now.Add(time.Minute)})
	s.Add(open, ShareEntry{Views: 0, Created: now.Add(time.Second), Expires: now.Add(time.Hour)})
	for range 3 { // any number of views until it expires
		if _, ok, _ := s.View(open); !ok {
			t.Fatal("a link without a view limit stopped")
		}
	}
	now = now.Add(2 * time.Minute)
	if _, ok := s.Peek(old); ok {
		t.Fatal("an expired link still opens")
	}
	if l := s.List(); len(l) != 1 || l[0].Viewed != 3 || l[0].Views != 0 {
		t.Fatalf("list %+v", l)
	}
	s.Add(strings.Repeat("3", 64), ShareEntry{Created: now, Expires: now.Add(time.Hour)})
	if _, there := s.r.Snapshot()[old]; there {
		t.Fatal("the expired link was not dropped when the next one was made")
	}
	if ok, _ := s.Remove(open[:8]); ok {
		t.Fatal("a short id removed a link")
	}
	if ok, err := s.Remove(open[:ShareIDLen]); !ok || err != nil {
		t.Fatal("not withdrawn", err)
	}
	if _, ok := s.Peek(open); ok {
		t.Fatal("a withdrawn link still opens")
	}
}

// countingStore counts how often the version is asked for: what a lookup
// costs in Redis.
type countingStore struct {
	memStore
	versions int
}

func (s *countingStore) Version() (int64, error) { s.versions++; return s.memStore.Version() }

// Tokens nobody made cost one refresh a second, however many come; a link
// made on another host is still found.
func TestSharesMissesRefreshRarely(t *testing.T) {
	st := &countingStore{memStore: memStore{m: map[string]string{}}}
	a, _ := NewShares("")
	b, _ := NewShares("")
	now := time.Now()
	a.now, b.now = func() time.Time { return now }, func() time.Time { return now }
	if err := a.Share(st); err != nil {
		t.Fatal(err)
	}
	b.Share(st)
	st.versions = 0
	for i := range 1000 {
		b.View(strings.Repeat("0", 63) + string(rune('a'+i%6)))
	}
	if st.versions > 1 {
		t.Fatalf("1000 unknown tokens asked the store %d times", st.versions)
	}
	hash := strings.Repeat("cd", 32)
	a.Add(hash, ShareEntry{Views: 1, Created: now, Expires: now.Add(time.Hour)})
	now = now.Add(1100 * time.Millisecond)
	if _, ok, err := b.View(hash); !ok || err != nil {
		t.Fatalf("a link made on the other host: %v %v", ok, err)
	}
}
