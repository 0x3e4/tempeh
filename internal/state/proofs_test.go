package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A proof seen is kept under its header, for every worker on the file; a
// file that says what no proof seen can be keeps nothing of it.
func TestProofsSeenKept(t *testing.T) {
	file := filepath.Join(t.TempDir(), "proofs-seen.json")
	a, err := NewProofsSeen(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Seen("cloudflare", "X-Origin-Proof"); ok {
		t.Fatal("seen before it was")
	}
	at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := a.Note("cloudflare", "X-Origin-Proof", at); err != nil {
		t.Fatal(err)
	}
	b, err := NewProofsSeen(file) // another worker, or this one restarted
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := b.Seen("cloudflare", "x-origin-proof"); !ok || !e.At.Equal(at) || e.Header != "x-origin-proof" {
		t.Fatalf("not kept: %+v %v", e, ok)
	}
	if _, ok := b.Seen("cloudflare", "X-Other-Proof"); ok {
		t.Fatal("seen under a header it was not")
	}
	if _, ok := b.Seen("fastly", "X-Origin-Proof"); ok {
		t.Fatal("seen for a proxy it was not")
	}
	// What no reader would take is not written either.
	for _, odd := range [][2]string{{"Cloudflare", "x-origin-proof"}, {"cloudflare", "x origin"}, {"cloudflare", "x-" + strings.Repeat("a", 127)}} {
		if err := a.Note(odd[0], odd[1], at); err == nil {
			t.Errorf("noted %q", odd)
		}
	}
	var none *ProofsSeen
	if _, ok := none.Seen("cloudflare", "x-origin-proof"); ok || len(none.List()) != 0 {
		t.Fatal("a nil table has proofs")
	}
	for _, odd := range []string{
		`{"cloudflare": {"proxy": "fastly", "header": "x-origin-proof", "at": "2026-12-10T12:00:00Z"}}`,
		`{"Cloudflare": {"proxy": "Cloudflare", "header": "x-origin-proof", "at": "2026-12-10T12:00:00Z"}}`,
		`{"cloudflare": {"proxy": "cloudflare", "header": "X-Origin-Proof", "at": "2026-12-10T12:00:00Z"}}`,
		`{"cloudflare": {"proxy": "cloudflare", "header": "x origin", "at": "2026-12-10T12:00:00Z"}}`,
		`{"cloudflare": {"proxy": "cloudflare", "header": "", "at": "2026-12-10T12:00:00Z"}}`,
		`{"cloudflare": {"proxy": "cloudflare", "header": "x-origin-proof"}}`,
	} {
		os.WriteFile(file, []byte(odd), 0o600)
		if c, err := NewProofsSeen(file); err != nil || len(c.List()) != 0 {
			t.Fatalf("%s: %v %+v", odd, err, c.List())
		}
	}
}

// Forgotten on one worker, the others see it at their next refresh, and
// Watch tells them.
func TestProofsSeenForgotten(t *testing.T) {
	file := filepath.Join(t.TempDir(), "proofs-seen.json")
	a, _ := NewProofsSeen(file)
	b, _ := NewProofsSeen(file)
	var seen []map[string]ProofSeen
	b.Watch(func(m map[string]ProofSeen) { seen = append(seen, m) })
	if err := a.Note("cloudflare", "x-origin-proof", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Seen("cloudflare", "x-origin-proof"); !ok || len(seen) != 1 || len(seen[0]) != 1 {
		t.Fatalf("not refreshed: %v", seen)
	}
	time.Sleep(10 * time.Millisecond) // a file changed within its time's resolution
	// Forgotten as the file has it now: a worker that has not read it
	// since another kept the proof finds it all the same.
	c, _ := NewProofsSeen(filepath.Join(t.TempDir(), "other.json"))
	c.r.file = file
	if found, err := c.Forget("cloudflare"); !found || err != nil {
		t.Fatalf("forget on a worker that had not read it: %v %v", found, err)
	}
	if err := a.Note("cloudflare", "x-origin-proof", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if found, err := a.Forget("cloudflare"); !found || err != nil {
		t.Fatalf("forget: %v %v", found, err)
	}
	if found, _ := a.Forget("cloudflare"); found {
		t.Fatal("forgotten twice")
	}
	if err := b.Refresh(); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Seen("cloudflare", "x-origin-proof"); ok || len(seen) < 2 || len(seen[len(seen)-1]) != 0 {
		t.Fatalf("forgotten, still seen: %v", seen)
	}
}

// With Redis, a worker that has not read the store since another kept the
// proof forgets it all the same, and says so.
func TestProofsSeenSharedForget(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	a, _ := NewProofsSeen("")
	b, _ := NewProofsSeen("")
	if err := a.Share(st); err != nil {
		t.Fatal(err)
	}
	if err := b.Share(st); err != nil {
		t.Fatal(err)
	}
	if err := a.Note("cloudflare", "x-origin-proof", time.Now()); err != nil {
		t.Fatal(err)
	}
	if found, err := b.Forget("cloudflare"); !found || err != nil {
		t.Fatalf("forget on a stale worker: %v %v", found, err)
	}
	if err := a.Refresh(); err != nil {
		t.Fatal(err)
	}
	if a.Kept("cloudflare") || len(st.m) != 0 {
		t.Fatalf("still kept: %v %v", a.List(), st.m)
	}
}
