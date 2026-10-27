// Package flock coordinates tempeh workers that share a data directory.
// Each worker holds a lock on a file of its own while it runs, and changes
// to shared state files are made under a lock, so two workers never
// overwrite each other's changes.
//
// The locks are advisory flock(2) locks: they work between containers that
// mount the same volume on one host, and the kernel releases them when a
// process dies, however it dies.
package flock

import (
	"errors"
	"os"
	"time"
)

// ErrLocked is returned by TryLock when another process holds the lock.
var ErrLocked = errors.New("locked by another process")

// Lock waits for an exclusive lock on path, creating the file if needed.
// The returned function releases it.
func Lock(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, err
	}
	if err := lock(f, true); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// TryLock takes an exclusive lock on path, retrying for up to wait while
// another process holds it, and returns ErrLocked if it stays held.
func TryLock(path string, wait time.Duration) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err := lock(f, false)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if !errors.Is(err, ErrLocked) || time.Now().After(deadline) {
			f.Close()
			return nil, err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Held reports whether a process holds the lock on path. ok is false when
// that cannot be told: the file does not exist, or the platform has no
// flock.
func Held(path string) (held, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return false, false
	}
	defer f.Close()
	return probe(f)
}
