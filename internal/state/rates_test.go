package state

import (
	"fmt"
	"testing"
	"time"
)

// Regression: a full table of keys counted this minute makes room for a
// new key without going through all of them, and stays bounded. Going
// through every key cost about 4 ms per new key at 100k keys, under the
// lock every other client's count waits on.
func TestRatesFullTableInsertIsCheap(t *testing.T) {
	r := NewRates(100_000)
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { return now }
	for i := range 100_000 {
		r.Add(fmt.Sprintf("ep\x00a\x002001:db8:%x:%x::/64", i>>16, i&0xffff))
	}
	start := time.Now()
	for i := range 500 {
		r.Add(fmt.Sprintf("new-%d", i))
	}
	if d := time.Since(start); d > 250*time.Millisecond {
		t.Errorf("500 new keys into a full table took %v", d)
	}
	if n := len(r.keys); n > 100_000 {
		t.Errorf("%d keys, more than the bound", n)
	}
	// Idle keys still go first, once a minute.
	now = now.Add(3 * time.Minute)
	r.Add("fresh")
	if n := len(r.keys); n != 1 {
		t.Errorf("idle keys kept: %d", n)
	}
}
