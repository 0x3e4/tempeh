package stats

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Lifetime is what tempeh kept from the upstream since it started counting.
// The stats forget after their retention; this total doesn't.
//
// Each worker counts its own decisions and writes only its own total, so
// nothing is counted twice however often it is written, and what a worker
// shows is the sum of all of them. A worker that joins later adds to the
// sum and doesn't start one of its own.
type Lifetime struct {
	Since time.Time `json:"since"`
	// Through is when the total was last written. Restoring the event log
	// after a restart skips what happened up to then: it is counted.
	Through  time.Time `json:"through"`
	Requests uint64    `json:"requests"`
	Bytes    uint64    `json:"bytes"` // estimated
}

// LifetimeStore is where workers on different hosts keep their totals, by
// worker: a cluster.Set.
type LifetimeStore interface {
	Load() (map[string]string, int64, error)
	Put(pairs ...string) error
}

// OpenLifetime starts this worker's total, from the file if there is one.
// An empty path keeps it in memory. A file that can't be read is reported,
// and the total starts over.
func (a *Aggregator) OpenLifetime(path string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.file = path
	a.lifetime = &Lifetime{Since: a.now().UTC()}
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var l Lifetime
	if err := json.Unmarshal(data, &l); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	a.lifetime, a.floor = &l, l.Through
	return nil
}

// ShareLifetime writes this worker's total to its file and to the store (nil
// without one), and reads the others': the files next to its own, which
// workers on one data directory share, and the store. A store that lost a
// total gets it again. A worker that lost its file gets its total back from
// the store: a total never goes down.
func (a *Aggregator) ShareLifetime(node string, store LifetimeStore) error {
	a.mu.Lock()
	if a.lifetime == nil {
		a.mu.Unlock()
		return nil
	}
	file := a.file
	a.mu.Unlock()

	others, err := lifetimeFiles(file)
	var stored map[string]string
	if store != nil {
		var serr error
		if stored, _, serr = store.Load(); serr != nil {
			err = errors.Join(err, serr)
			store = nil // down: its turn comes with the next round
		}
	}
	for name, v := range stored {
		var l Lifetime
		if json.Unmarshal([]byte(v), &l) != nil {
			continue
		}
		if name == node {
			a.adoptLifetime(l)
		} else if l.Requests >= others[name].Requests {
			others[name] = l
		}
	}
	data, werr := a.saveLifetime()
	err = errors.Join(err, werr)
	if store != nil && data != nil && stored[node] != string(data) {
		err = errors.Join(err, store.Put(node, string(data)))
	}
	delete(others, node)
	a.mu.Lock()
	defer a.mu.Unlock()
	// A total only grows: a store that is down or lost its data doesn't
	// take the others' away from the sum.
	for name, l := range a.others {
		if l.Requests >= others[name].Requests {
			others[name] = l
		}
	}
	a.others = others
	return err
}

// adoptLifetime takes l if it is ahead of this worker's total, which only
// happens when the file was lost.
func (a *Aggregator) adoptLifetime(l Lifetime) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if l.Requests > a.lifetime.Requests {
		a.lifetime = &l
		a.floor = l.Through
	}
}

// saveLifetime writes the file if the total changed, replacing it in one
// step, so a crash leaves the last one. It returns the total as JSON.
func (a *Aggregator) saveLifetime() ([]byte, error) {
	a.mu.Lock()
	if a.lifetime.Requests != a.written {
		a.lifetime.Through = a.now().UTC()
	}
	data, err := json.Marshal(a.lifetime)
	unchanged := a.lifetime.Requests == a.written
	requests, path := a.lifetime.Requests, a.file
	a.mu.Unlock()
	if err != nil || unchanged || path == "" {
		return data, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".saved-*")
	if err != nil {
		return data, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return data, err
	}
	if err := tmp.Close(); err != nil {
		return data, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return data, err
	}
	a.mu.Lock()
	a.written = requests
	a.mu.Unlock()
	return data, nil
}

// lifetimeFiles reads the totals next to file, by worker: saved.json is the
// worker without a name, saved.<node>.json the worker node. A file that
// can't be read counts as not there, and is reported.
func lifetimeFiles(file string) (map[string]Lifetime, error) {
	out := map[string]Lifetime{}
	if file == "" {
		return out, nil
	}
	dir, base := filepath.Split(file)
	first, _, _ := strings.Cut(base, ".")
	ext := filepath.Ext(base)
	names, err := filepath.Glob(filepath.Join(dir, first+"*"+ext))
	if err != nil {
		return out, err
	}
	var errs []error
	for _, p := range names {
		name := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(filepath.Base(p), first), "."), ext)
		if p == filepath.Clean(file) {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var l Lifetime
		if err := json.Unmarshal(data, &l); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			continue
		}
		out[name] = l
	}
	return out, errors.Join(errs...)
}

// Saved returns the sum over all workers, nil if it isn't kept.
func (a *Aggregator) Saved() *Lifetime {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lifetime == nil {
		return nil
	}
	l := *a.lifetime
	for _, o := range a.others {
		l.Requests += o.Requests
		l.Bytes += o.Bytes
		if !o.Since.IsZero() && o.Since.Before(l.Since) {
			l.Since = o.Since
		}
	}
	return &l
}
