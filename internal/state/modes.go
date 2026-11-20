package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"sync"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/flock"
)

// RuleModes are per-rule mode overrides set at runtime (for example
// promoting a shadow rule to enforce). They take precedence over what the
// rule files say and are persisted so they survive restarts. Workers that
// share the file share the overrides, like Bans.
type RuleModes struct {
	mu    sync.Mutex
	tombs tombs // what it removed just after its store lost its data
	m     map[string]engine.Mode
	file  string
	seen  os.FileInfo
	// store, with Share, holds the overrides instead of the file, at
	// version ver as last read.
	store Store
	ver   int64
	// pending: a store is configured but has not answered (Pend); changes
	// are refused until Share.
	pending bool
}

// Pend marks the overrides as waiting for their store (cluster.redis is set
// and Redis has not answered yet). Until Share, changes are refused with
// ErrNotShared: made to this worker's file alone, an override would be
// replaced by the store's when it is attached (an enforce someone chose
// would be back in shadow), and the other workers would not see it.
func (r *RuleModes) Pend() {
	r.mu.Lock()
	r.pending = r.store == nil
	r.mu.Unlock()
}

// NewRuleModes loads overrides from file if it exists. An empty file name
// keeps them in memory only.
func NewRuleModes(file string) (*RuleModes, error) {
	r := &RuleModes{m: map[string]engine.Mode{}, file: file}
	if file == "" {
		return r, nil
	}
	m, info, err := readModes(file)
	if err != nil {
		return nil, err
	}
	r.m, r.seen = m, info
	return r, nil
}

func readModes(file string) (map[string]engine.Mode, os.FileInfo, error) {
	m := map[string]engine.Mode{}
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if err := json.NewDecoder(f).Decode(&m); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	for id, mode := range m {
		if !validMode(mode) {
			return nil, nil, fmt.Errorf("%s: rule %s: invalid mode %q", file, id, mode)
		}
	}
	return m, info, nil
}

func validMode(m engine.Mode) bool {
	return m == engine.ModeEnforce || m == engine.ModeShadow || m == engine.ModeOff
}

// Set overrides the mode of a rule; an empty mode removes the override.
func (r *RuleModes) Set(id string, mode engine.Mode) error {
	if mode != "" && !validMode(mode) {
		return fmt.Errorf("invalid mode %q (want enforce, shadow or off)", mode)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending {
		return ErrNotShared
	}
	if r.store != nil {
		// The store lost its data since this worker last read it: give it
		// the overrides first, as a refresh would, or this change would be
		// all it holds, and every other override would be lifted.
		ver, err := r.store.Version()
		if err != nil {
			return err
		}
		if storeLost(r.ver, ver, false) {
			if _, err := r.reloadShared(true); err != nil {
				return err
			}
		}
		if mode == "" {
			if old, ok := r.m[id]; ok {
				r.tombs.removed(id, string(old))
			}
			err = r.store.Delete(id)
		} else {
			r.tombs.forget(id)
			err = r.store.Put(id, string(mode))
		}
		if err != nil {
			return err
		}
		_, err = r.reloadShared(true)
		return err
	}
	if r.file == "" {
		setMode(r.m, id, mode)
		return nil
	}
	unlock, err := flock.Lock(r.file + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	m, _, err := readModes(r.file) // with the other workers' changes
	if err != nil {
		return err
	}
	setMode(m, id, mode)
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(r.file, data, 0o640); err != nil {
		return err
	}
	r.m = m
	if info, err := os.Stat(r.file); err == nil {
		r.seen = info
	}
	return nil
}

func setMode(m map[string]engine.Mode, id string, mode engine.Mode) {
	if mode == "" {
		delete(m, id)
	} else {
		m[id] = mode
	}
}

// Refresh reloads the file if another worker changed it, and reports
// whether the overrides changed (the rules then need a rebuild).
func (r *RuleModes) Refresh() (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.store != nil {
		return r.reloadShared(false)
	}
	if r.file == "" {
		return false, nil
	}
	info, err := os.Stat(r.file)
	if errors.Is(err, os.ErrNotExist) {
		info, err = nil, nil
	}
	if err != nil || sameFile(r.seen, info) {
		return false, err
	}
	m, info, err := readModes(r.file)
	if err != nil {
		return false, err
	}
	r.seen = info
	if maps.Equal(m, r.m) {
		return false, nil
	}
	r.m = m
	return true, nil
}

// All returns a copy of the overrides.
func (r *RuleModes) All() map[string]engine.Mode {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.m)
}
