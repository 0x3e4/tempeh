package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/0x3e4/tempeh/internal/flock"
)

// Records is a small table changed at runtime, by key: in a file next to
// the bans that all workers share, or in a Store across hosts. Snapshot is
// read on every request and takes no lock. Like the bypasses, records
// survive a restart.
type Records[T any] struct {
	mu      sync.Mutex
	tombs   tombs // what it removed just after its store lost its data
	m       map[string]T
	snap    atomic.Pointer[map[string]T]
	gen     atomic.Uint64 // one more with every change
	file    string
	seen    os.FileInfo
	store   Store
	pending bool // a store is configured and not attached yet
	ver     int64
	max     int
	valid   func(key string, v T) bool  // what a file or the store may hold
	hook    func(snapshot map[string]T) // after every change, with the lock held
	perm    os.FileMode                 // of the file; 0 is 0o640, secrets take 0o600
	fresh   bool                        // with a store, read it before every change, never edit a stale copy (the MCP tables)
}

func newRecords[T any](file string, max int, valid func(string, T) bool, hook func(map[string]T)) (*Records[T], error) {
	r := &Records[T]{file: file, m: map[string]T{}, max: max, valid: valid, hook: hook}
	if file != "" {
		m, info, err := r.read()
		if err != nil {
			return nil, err
		}
		r.m, r.seen = m, info
	}
	r.publish()
	return r, nil
}

func (r *Records[T]) read() (map[string]T, os.FileInfo, error) {
	raw := map[string]T{}
	data, err := os.ReadFile(r.file)
	if errors.Is(err, os.ErrNotExist) {
		return raw, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", r.file, err)
	}
	info, err := os.Stat(r.file)
	return r.keepValid(raw), info, err
}

func (r *Records[T]) keepValid(raw map[string]T) map[string]T {
	m := make(map[string]T, len(raw))
	for k, v := range raw {
		if (r.valid == nil || r.valid(k, v)) && len(m) < r.max {
			m[k] = v
		}
	}
	return m
}

func (r *Records[T]) publish() {
	m := maps.Clone(r.m)
	r.snap.Store(&m)
	r.gen.Add(1)
	if r.hook != nil {
		r.hook(m)
	}
}

// Snapshot is the table as it is; it must not be changed. A nil Records
// has none.
func (r *Records[T]) Snapshot() map[string]T {
	if r == nil {
		return nil
	}
	return *r.snap.Load()
}

// Gen changes whenever the table does. A nil Records is at 0.
func (r *Records[T]) Gen() uint64 {
	if r == nil {
		return 0
	}
	return r.gen.Load()
}

// Put sets entries. With keep, an entry already there stays as it is, so
// whoever added it first and when is kept.
func (r *Records[T]) Put(entries map[string]T, keep bool) error {
	return r.change(func(m map[string]T) ([]string, []string, error) {
		var put []string
		n := len(m)
		for k := range entries {
			if _, there := m[k]; !there {
				n++
			} else if keep {
				continue
			}
			put = append(put, k)
		}
		if n > r.max {
			return nil, nil, fmt.Errorf("at most %d entries", r.max)
		}
		for _, k := range put {
			m[k] = entries[k]
		}
		return put, nil, nil
	}, entries)
}

// Delete removes key. It reports whether it was there.
func (r *Records[T]) Delete(key string) (bool, error) {
	r.mu.Lock()
	_, ok := r.m[key]
	r.mu.Unlock()
	if !ok {
		return false, nil
	}
	return true, r.change(func(m map[string]T) ([]string, []string, error) {
		delete(m, key)
		return nil, []string{key}, nil
	}, nil)
}

// Pend marks the table as waiting for its store (cluster.redis is set and
// Redis has not answered yet). Until Share, changes are refused: made to the
// file alone, a removal would be undone when the store is attached, and
// the other workers would not see it meanwhile.
func (r *Records[T]) Pend() {
	r.mu.Lock()
	r.pending = r.store == nil
	r.mu.Unlock()
}

// change applies edit to the file, under its lock and with the other
// workers' changes; with a store, it puts and deletes the fields edit names.
func (r *Records[T]) change(edit func(map[string]T) (put, del []string, err error), values map[string]T) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending {
		return ErrNotShared
	}
	if r.store != nil {
		// The store lost its data since this worker last read it: give it
		// the table first, as a refresh would, or this change would be all
		// the store holds once it raised the version.
		ver, err := r.store.Version()
		if err != nil {
			return err
		}
		if storeLost(r.ver, ver, false) || r.fresh {
			if err := r.reloadShared(true); err != nil {
				return err
			}
		}
		put, del, err := edit(maps.Clone(r.m))
		if err != nil {
			return err
		}
		if len(del) > 0 {
			for _, k := range del {
				if old, ok := r.m[k]; ok {
					if data, err := json.Marshal(old); err == nil {
						r.tombs.removed(k, string(data))
					}
				}
			}
			if err := r.store.Delete(del...); err != nil {
				return err
			}
		}
		var pairs []string
		for _, k := range put {
			data, err := json.Marshal(values[k])
			if err != nil {
				return err
			}
			pairs = append(pairs, k, string(data))
		}
		if len(pairs) > 0 {
			r.tombs.forget(put...)
			if err := r.store.Put(pairs...); err != nil {
				return err
			}
		}
		return r.reloadShared(true)
	}
	if r.file == "" {
		if _, _, err := edit(r.m); err != nil {
			return err
		}
		r.publish()
		return nil
	}
	unlock, err := flock.Lock(r.file + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	m, _, err := r.read()
	if err != nil {
		return err
	}
	if _, _, err := edit(m); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(r.file, data, r.mode()); err != nil {
		return err
	}
	r.m = m
	if info, err := os.Stat(r.file); err == nil {
		r.seen = info
	}
	r.publish()
	return nil
}

// Refresh picks up what other workers changed.
func (r *Records[T]) Refresh() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.store != nil {
		return r.reloadShared(false)
	}
	if r.file == "" {
		return nil
	}
	info, err := os.Stat(r.file)
	if errors.Is(err, os.ErrNotExist) {
		info, err = nil, nil
	}
	if err != nil || sameFile(r.seen, info) {
		return err
	}
	m, info, err := r.read()
	if err != nil {
		return err
	}
	r.m, r.seen = m, info
	r.publish()
	return nil
}

// Share moves the table to st, for workers on different hosts.
func (r *Records[T]) Share(st Store) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ver, err := st.Version()
	if err != nil {
		return err
	}
	if ver == 0 && len(r.m) > 0 {
		var pairs []string
		for k, v := range r.m {
			data, err := json.Marshal(v)
			if err != nil {
				return err
			}
			pairs = append(pairs, k, string(data))
		}
		if err := st.Put(pairs...); err != nil {
			return err
		}
	}
	r.store, r.pending = st, false
	return r.reloadShared(true)
}

func (r *Records[T]) reloadShared(always bool) error {
	if !always {
		ver, err := r.store.Version()
		if err != nil || ver == r.ver {
			return err
		}
	}
	fields, ver, err := r.store.Load()
	if err != nil {
		return err
	}
	if storeLost(r.ver, ver, false) {
		r.tombs.lost()
	}
	if storeLost(r.ver, ver, false) && len(r.m) > 0 {
		// The store lost its data (Redis restarted without it): give it
		// ours, which has every removal, rather than empty the table or
		// leave it to a worker that starts later with an older file. If
		// another worker wrote first after the loss, only what the store
		// lacks: that worker gave it its table, whose values may be newer.
		mine := map[string]string{}
		for k, v := range r.m {
			data, err := json.Marshal(v)
			if err != nil {
				return err
			}
			mine[k] = string(data)
		}
		if err := r.store.Put(lostPairs(fields, mine)...); err != nil {
			return err
		}
		if fields, ver, err = r.store.Load(); err != nil {
			return err
		}
	}
	if pairs := r.tombs.sweep(fields); len(pairs) > 0 {
		_ = r.store.DeleteIf(pairs...) // removed here, given back by a worker that found the loss later
	}
	raw := map[string]T{}
	for k, s := range fields {
		var v T
		if json.Unmarshal([]byte(s), &v) == nil {
			raw[k] = v
		}
	}
	m := r.keepValid(raw)
	if ver == r.ver && reflect.DeepEqual(m, r.m) {
		return nil // as it was: nobody has to look anew
	}
	r.m, r.ver = m, ver
	r.keepFile()
	r.publish()
	return nil
}

// keepFile writes the table as the store has it to the file, so that a
// worker that seeds an empty store from its file later (Share) brings back
// nothing that was removed meanwhile.
func (r *Records[T]) keepFile() {
	if r.file == "" {
		return
	}
	unlock, err := flock.Lock(r.file + ".lock")
	if err != nil {
		return
	}
	defer unlock()
	if data, err := json.MarshalIndent(r.m, "", "  "); err == nil && WriteFileAtomic(r.file, data, r.mode()) == nil {
		if info, err := os.Stat(r.file); err == nil {
			r.seen = info
		}
	}
}

// mode is the file's permission: 0o640, or what the table asked for.
func (r *Records[T]) mode() os.FileMode {
	if r.perm != 0 {
		return r.perm
	}
	return 0o640
}

// Remove deletes key as it is in the file or the store now, not as this
// worker last read it: a record another worker made a moment ago goes too.
// It reports whether the record was there.
func (r *Records[T]) Remove(key string) (bool, error) {
	found := false
	err := r.change(func(m map[string]T) ([]string, []string, error) {
		_, found = m[key]
		delete(m, key)
		return nil, []string{key}, nil
	}, nil)
	return found, err
}

// Reload reads the file or the store whatever it looks like: two writes
// within a moment can leave a file with the same inode number, size and
// time, which Refresh takes for unchanged. For lookups that missed (an MCP
// token another worker made a moment ago), which come at most once a second.
func (r *Records[T]) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.store != nil {
		return r.reloadShared(true)
	}
	if r.file == "" {
		return nil
	}
	m, info, err := r.read()
	if err != nil {
		return err
	}
	same := reflect.DeepEqual(m, r.m)
	r.m, r.seen = m, info
	if !same {
		r.publish()
	}
	return nil
}

// Fits says whether entries under keys could be put now, without putting
// them: the table shared (not waiting for its store), and room for those
// not there yet. What changes it in between is caught by Put itself.
func (r *Records[T]) Fits(keys []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending {
		return ErrNotShared
	}
	n := len(r.m)
	seen := map[string]bool{}
	for _, k := range keys {
		if _, there := r.m[k]; !there && !seen[k] {
			n++
		}
		seen[k] = true
	}
	if n > r.max {
		return fmt.Errorf("at most %d entries", r.max)
	}
	return nil
}

// Swap removes the keys drop names and puts entries, in one change: one
// write of the file, one round to the store.
func (r *Records[T]) Swap(drop []string, entries map[string]T) error {
	return r.change(func(m map[string]T) ([]string, []string, error) {
		var del, put []string
		for _, k := range drop {
			if _, ok := m[k]; ok {
				delete(m, k)
				del = append(del, k)
			}
		}
		n := len(m)
		for k := range entries {
			if _, there := m[k]; !there {
				n++
			}
			put = append(put, k)
		}
		if n > r.max {
			return nil, nil, fmt.Errorf("at most %d entries", r.max)
		}
		for _, k := range put {
			m[k] = entries[k]
		}
		return put, del, nil
	}, entries)
}
