package state

import (
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func blocked(b *Blocklist, p string) bool {
	_, es, _ := b.Snapshot()
	for _, e := range es {
		if e.Prefix == netip.MustParsePrefix(p) {
			return true
		}
	}
	return false
}

// Regression: after Redis lost its data, the first write (a new
// escalation) gave the store a version again, nobody saw the loss, and
// every worker dropped what it had taken from the store.
func TestBlocklistStoreLossThenEscalation(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	a, b := NewBlocklist(100), NewBlocklist(100)
	a.Share(st)
	b.Share(st)
	a.Add(netip.MustParsePrefix("192.0.2.1/32"), time.Hour, "r")
	b.Add(netip.MustParsePrefix("198.51.100.7/32"), time.Hour, "r")
	for range 2 {
		a.Exchange()
		b.Exchange()
	}
	if !blocked(a, "198.51.100.7/32") || !blocked(b, "192.0.2.1/32") {
		t.Fatal("not shared")
	}

	st.m, st.ver = map[string]string{}, 0 // Redis restarted without its data
	a.Add(netip.MustParsePrefix("203.0.113.9/32"), time.Hour, "r")
	for range 2 {
		a.Exchange()
		b.Exchange()
	}
	for i, w := range []*Blocklist{a, b} {
		for _, p := range []string{"192.0.2.1/32", "198.51.100.7/32", "203.0.113.9/32"} {
			if !blocked(w, p) {
				t.Errorf("worker %d no longer blocks %s (store holds %d)", i, p, len(st.m))
			}
		}
	}
	if len(st.m) != 3 {
		t.Errorf("the store holds %d entries after the loss, want 3", len(st.m))
	}
}

// Regression: an unblock as the first write after the loss did the same.
// Now nothing else is dropped. The unblock itself can come back, as a
// ban's removal can: the other worker still holds the entry and gives it
// back with the rest (README "Several workers"); it expires on its own.
func TestBlocklistStoreLossThenRemove(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	a, b := NewBlocklist(100), NewBlocklist(100)
	a.Share(st)
	b.Share(st)
	a.Add(netip.MustParsePrefix("192.0.2.1/32"), time.Hour, "r")
	a.Add(netip.MustParsePrefix("192.0.2.2/32"), time.Hour, "r")
	a.Exchange()
	b.Exchange()

	st.m, st.ver = map[string]string{}, 0
	b.Remove(netip.MustParsePrefix("192.0.2.2/32"))
	b.Exchange()
	a.Exchange()
	b.Exchange()
	for i, w := range []*Blocklist{a, b} {
		if !blocked(w, "192.0.2.1/32") {
			t.Errorf("worker %d no longer blocks 192.0.2.1/32", i)
		}
	}
}

// Regression: a worker that saw the loss gave the store its entries only
// at its next Exchange; another worker writing in between dropped them
// for a round, and its enforcer unblocked them.
func TestBlocklistStoreLossRestoredAtOnce(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	a, b := NewBlocklist(100), NewBlocklist(100)
	a.Share(st)
	b.Share(st)
	a.Add(netip.MustParsePrefix("192.0.2.1/32"), time.Hour, "r")
	a.Exchange()
	b.Exchange()

	st.m, st.ver = map[string]string{}, 0
	a.Exchange()
	b.Add(netip.MustParsePrefix("203.0.113.9/32"), time.Hour, "r")
	b.Exchange()
	if !blocked(b, "192.0.2.1/32") {
		t.Error("b dropped 192.0.2.1/32 until a's next Exchange")
	}
}

// Every worker sees a loss for itself, whoever writes first after it: a
// worker just started, which never read the store, writes first, and the
// others still keep what they hold.
func TestBlocklistStoreLossFirstWriterNew(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	a, b := NewBlocklist(100), NewBlocklist(100)
	a.Share(st)
	b.Share(st)
	a.Add(netip.MustParsePrefix("192.0.2.1/32"), time.Hour, "r")
	b.Add(netip.MustParsePrefix("198.51.100.7/32"), time.Hour, "r")
	for range 2 {
		a.Exchange()
		b.Exchange()
	}

	st.m, st.ver = map[string]string{}, 0
	c := NewBlocklist(100) // started with Redis, never read it
	c.Share(st)
	c.Add(netip.MustParsePrefix("203.0.113.9/32"), time.Hour, "r")
	c.Exchange()
	for range 2 {
		b.Exchange()
		a.Exchange()
		c.Exchange()
	}
	for i, w := range []*Blocklist{a, b, c} {
		for _, p := range []string{"192.0.2.1/32", "198.51.100.7/32", "203.0.113.9/32"} {
			if !blocked(w, p) {
				t.Errorf("worker %d no longer blocks %s", i, p)
			}
		}
	}
}

// A loss between the version read and the write: the write makes the
// store anew, and the worker sees that from the version it reads after.
func TestBlocklistStoreLossDuringExchange(t *testing.T) {
	st := &wipeAfterVersion{memStore: memStore{m: map[string]string{}}}
	a, b := NewBlocklist(100), NewBlocklist(100)
	a.Share(st)
	b.Share(st)
	a.Add(netip.MustParsePrefix("192.0.2.1/32"), time.Hour, "r")
	a.Exchange()
	b.Exchange()

	st.wipe = true // gone right after b reads the version
	b.Add(netip.MustParsePrefix("198.51.100.7/32"), time.Hour, "r")
	b.Exchange()
	for range 2 {
		a.Exchange()
		b.Exchange()
	}
	for i, w := range []*Blocklist{a, b} {
		for _, p := range []string{"192.0.2.1/32", "198.51.100.7/32"} {
			if !blocked(w, p) {
				t.Errorf("worker %d no longer blocks %s", i, p)
			}
		}
	}
}

// wipeAfterVersion empties the store once, right after a Version, as a
// Redis that starts again between two calls would.
type wipeAfterVersion struct {
	memStore
	wipe bool
}

func (s *wipeAfterVersion) Version() (int64, error) {
	v, err := s.memStore.Version()
	if s.wipe {
		s.wipe = false
		s.mu.Lock()
		s.m, s.ver = map[string]string{}, 0
		s.mu.Unlock()
	}
	return v, err
}

// A list that waits for its store is ready once the store was read, or
// once it has not answered for a while: Redis is down then, and the
// worker's own list is all there is.
func TestBlocklistReady(t *testing.T) {
	if !NewBlocklist(10).Ready() {
		t.Error("an unshared list is not ready")
	}
	now := time.Now()
	st := &memStore{m: map[string]string{}}
	b := NewBlocklist(10)
	b.now = func() time.Time { return now }
	b.Share(st)
	b.Add(netip.MustParsePrefix("192.0.2.1/32"), time.Hour, "r")
	if b.Ready() {
		t.Error("ready before the store was read")
	}
	if err := b.Exchange(); err != nil || !b.Ready() {
		t.Errorf("not ready after an exchange: %v", err)
	}
	down := NewBlocklist(10)
	down.now = func() time.Time { return now }
	down.Share(st)
	now = now.Add(readyGrace + time.Second)
	if !down.Ready() {
		t.Error("still holding back after the grace")
	}
}

// What another worker wrote is taken as this worker would escalate it:
// not a range it never escalates, not for longer than an escalation
// lasts; an expired entry leaves the store, an entry escalated again does
// not.
func TestBlocklistTakesAsItWouldEscalate(t *testing.T) {
	now := time.Now()
	entry := func(p string, exp time.Time) string {
		data, _ := json.Marshal(BlockEntry{Prefix: netip.MustParsePrefix(p), Expires: exp, Source: "reputation"})
		return string(data)
	}
	st := &memStore{ver: 1 << 41, m: map[string]string{
		"192.0.2.1/32":      entry("192.0.2.1/32", now.Add(time.Hour)),
		"10.1.2.3/32":       entry("10.1.2.3/32", now.Add(time.Hour)),        // never_escalate here
		"2001:db8:0:1::/64": entry("2001:db8:0:1::/64", now.Add(time.Hour)),  // holds a never_escalate range
		"198.51.100.7/32":   entry("198.51.100.7/32", now.Add(48*time.Hour)), // longer than any escalation
		"203.0.113.9/32":    entry("203.0.113.9/32", now.Add(-time.Minute)),  // expired
		"203.0.113.10/32":   entry("203.0.113.10/32", now.Add(-time.Minute)), // expired
		"2001:db8:0:2::/64": entry("2001:db8:0:2::/64", now.Add(time.Hour)),
	}}
	never := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8:0:1::/112")}
	b := NewBlocklist(10)
	b.Accept = func(p netip.Prefix) bool {
		for _, n := range never {
			if n.Overlaps(p) {
				return false
			}
		}
		return true
	}
	b.MaxTTL = 24 * time.Hour
	b.Share(st)
	before, _ := st.Version()
	if err := b.Exchange(); err != nil {
		t.Fatal(err)
	}
	_, es, _ := b.Snapshot()
	if len(es) != 2 || !blocked(b, "192.0.2.1/32") || !blocked(b, "2001:db8:0:2::/64") {
		t.Fatalf("taken: %+v", es)
	}
	waitFor(t, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		_, a := st.m["203.0.113.9/32"]
		_, c := st.m["203.0.113.10/32"]
		return !a && !c
	})
	if after, _ := st.Version(); after != before+1 {
		t.Errorf("version %d -> %d: the expired entries are removed in one change", before, after)
	}

	// The expired entry is removed only while it is what was read: escalated
	// again meanwhile, it stays.
	again := entry("203.0.113.9/32", now.Add(time.Hour))
	st.Put("203.0.113.9/32", again)
	st.DeleteIf("203.0.113.9/32", entry("203.0.113.9/32", now.Add(-time.Minute)))
	if st.m["203.0.113.9/32"] != again {
		t.Error("DeleteIf removed an entry written again")
	}
}

// An entry this worker holds is not removed when another worker, on a
// longer escalate_ttl, extends it past this worker's MaxTTL: it is not
// taken, but it was not removed either.
func TestBlocklistLongerElsewhereIsNoRemoval(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	a, b := NewBlocklist(10), NewBlocklist(10)
	a.MaxTTL = 2 * time.Hour
	a.Share(st)
	b.Share(st)
	p := netip.MustParsePrefix("192.0.2.1/32")
	a.Add(p, time.Hour, "r")
	a.Exchange()
	b.Exchange()
	b.Add(p, 48*time.Hour, "r")
	b.Exchange()
	a.Exchange()
	if !blocked(a, "192.0.2.1/32") {
		t.Error("a dropped its own block when b extended it")
	}
}

// An entry this worker does not take (another worker's config) can still
// be unblocked here: it leaves the store for the workers that enforce it.
func TestBlocklistRemoveRefused(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	a, b := NewBlocklist(10), NewBlocklist(10)
	never := netip.MustParsePrefix("192.0.2.0/24")
	a.Accept = func(p netip.Prefix) bool { return !never.Overlaps(p) }
	a.Share(st)
	b.Share(st)
	p := netip.MustParsePrefix("192.0.2.1/32")
	b.Add(p, time.Hour, "r")
	b.Exchange()
	a.Exchange()
	if blocked(a, "192.0.2.1/32") {
		t.Fatal("a took what it never escalates")
	}
	if !a.Remove(p) {
		t.Fatal("a cannot unblock it")
	}
	a.Exchange()
	b.Exchange()
	if blocked(b, "192.0.2.1/32") || len(st.m) != 0 {
		t.Errorf("still enforced by b: store %v", st.m)
	}
}

// A store that refuses writes but answers reads is still read: the
// worker's list is the cluster's, with its own escalations still queued.
func TestBlocklistReadsWhenWritesFail(t *testing.T) {
	st := &readOnly{memStore: memStore{m: map[string]string{}}}
	a, b := NewBlocklist(10), NewBlocklist(10)
	a.Share(st)
	b.Share(st)
	a.Add(netip.MustParsePrefix("192.0.2.1/32"), time.Hour, "r")
	a.Exchange()
	st.refuse = true
	b.Add(netip.MustParsePrefix("198.51.100.7/32"), time.Hour, "r")
	if err := b.Exchange(); err == nil {
		t.Fatal("the write did not fail")
	}
	if !b.Ready() || !blocked(b, "192.0.2.1/32") || !blocked(b, "198.51.100.7/32") {
		t.Errorf("ready %v, list without the others' or its own", b.Ready())
	}
	st.refuse = false
	b.Exchange()
	a.Exchange()
	if !blocked(a, "198.51.100.7/32") {
		t.Error("the queued escalation never reached the store")
	}
}

// readOnly is a memStore that can refuse writes, as a Redis out of memory
// or a read-only replica does.
type readOnly struct {
	memStore
	refuse bool
}

var errReadOnly = errors.New("READONLY")

func (s *readOnly) Put(p ...string) error {
	if s.refuse && len(p) > 0 {
		return errReadOnly
	}
	return s.memStore.Put(p...)
}

func (s *readOnly) Delete(f ...string) error {
	if s.refuse && len(f) > 0 {
		return errReadOnly
	}
	return s.memStore.Delete(f...)
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out")
}
