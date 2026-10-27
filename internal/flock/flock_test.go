//go:build unix

package flock

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.lock")
	if _, ok := Held(path); ok {
		t.Fatal("a missing file has no known state")
	}
	unlock, err := TryLock(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if held, ok := Held(path); !held || !ok {
		t.Fatalf("Held = %v, %v while locked", held, ok)
	}
	// flock locks belong to the open file, so a second open in the same
	// process conflicts just like another worker would.
	start := time.Now()
	if _, err := TryLock(path, 300*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("second TryLock: %v, want ErrLocked", err)
	}
	if time.Since(start) < 250*time.Millisecond {
		t.Error("TryLock did not wait before giving up")
	}
	unlock()
	if held, ok := Held(path); held || !ok {
		t.Fatalf("Held = %v, %v after unlock", held, ok)
	}

	unlock, err = Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	go func() {
		u, err := Lock(path)
		if err == nil {
			u()
		}
		close(released)
	}()
	select {
	case <-released:
		t.Fatal("Lock did not wait for the holder")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case <-released:
	case <-time.After(2 * time.Second):
		t.Fatal("Lock still waiting after release")
	}
}
