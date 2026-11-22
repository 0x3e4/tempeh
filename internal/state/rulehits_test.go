package state

import (
	"path/filepath"
	"strconv"
	"testing"
)

// hitStore counts as Redis's HINCRBY does: without changing the version.
type hitStore struct{ memStore }

func (s *hitStore) IncrBy(f string, n int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, _ := strconv.ParseInt(s.m[f], 10, 64)
	s.m[f] = strconv.FormatInt(v+n, 10)
	return nil
}

// Rule hits add up over the workers and outlive a restart: each worker adds
// what it counted since its last flush, and one that starts again from zero
// finds the others' and its own earlier hits.
func TestRuleHitsShared(t *testing.T) {
	st := &hitStore{memStore{m: map[string]string{}}}
	a, _ := NewRuleHits("")
	b, _ := NewRuleHits("")
	if err := a.Share(st); err != nil {
		t.Fatal(err)
	}
	if err := b.Share(st); err != nil {
		t.Fatal(err)
	}
	if err := a.Flush(map[string]uint64{"sqlmap": 5}); err != nil {
		t.Fatal(err)
	}
	if err := b.Flush(map[string]uint64{"sqlmap": 3}); err != nil {
		t.Fatal(err)
	}
	if got := b.Total("sqlmap", 3); got != 8 {
		t.Fatalf("b: %d, want 8", got)
	}
	// What a counted since its flush shows at once, the others' after it reads.
	if got := a.Total("sqlmap", 7); got != 7 {
		t.Fatalf("a before reading b's: %d, want 7", got)
	}
	_ = a.Flush(map[string]uint64{"sqlmap": 7})
	if got := a.Total("sqlmap", 7); got != 10 {
		t.Fatalf("a: %d, want 10", got)
	}
	// A rollout: a new process counts from zero and keeps the 10.
	c, _ := NewRuleHits("")
	_ = c.Share(st)
	if got := c.Total("sqlmap", 0); got != 10 {
		t.Fatalf("after a restart: %d, want 10", got)
	}
	_ = c.Flush(map[string]uint64{"sqlmap": 2})
	if got := c.Total("sqlmap", 2); got != 12 {
		t.Fatalf("after a restart and 2 more: %d, want 12", got)
	}
	// A rule removed and added again in the same process counts from zero.
	_ = c.Flush(map[string]uint64{"sqlmap": 1})
	if got := c.Total("sqlmap", 1); got != 13 {
		t.Fatalf("re-added: %d, want 13", got)
	}
	// Deleted, it starts over everywhere.
	if err := c.Forget("sqlmap"); err != nil {
		t.Fatal(err)
	}
	_ = b.Flush(map[string]uint64{"sqlmap": 3})
	if got := b.Total("sqlmap", 3); got != 0 {
		t.Fatalf("after forget: %d, want 0", got)
	}
}

// Without Redis the hits go in a file next to the bans; a store never
// written takes them, so moving to Redis keeps them. Until the store
// answers nothing is written, and nothing is lost.
func TestRuleHitsFileAndPending(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rule-hits.json")
	h, err := NewRuleHits(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Flush(map[string]uint64{"wp": 4}); err != nil {
		t.Fatal(err)
	}
	again, err := NewRuleHits(file)
	if err != nil || again.Total("wp", 0) != 4 {
		t.Fatalf("from the file: %d %v", again.Total("wp", 0), err)
	}
	again.Pend()
	_ = again.Flush(map[string]uint64{"wp": 2}) // waits for the store
	st := &hitStore{memStore{m: map[string]string{}}}
	if err := again.Share(st); err != nil {
		t.Fatal(err)
	}
	if st.m["wp"] != "4" {
		t.Fatalf("the file's hits in the new store: %q", st.m["wp"])
	}
	_ = again.Flush(map[string]uint64{"wp": 2})
	if st.m["wp"] != "6" || again.Total("wp", 2) != 6 {
		t.Fatalf("after the pending flush: %q, %d", st.m["wp"], again.Total("wp", 2))
	}
	var none *RuleHits
	if none.Total("x", 9) != 9 || none.Forget("x") != nil {
		t.Error("a nil RuleHits")
	}
}
