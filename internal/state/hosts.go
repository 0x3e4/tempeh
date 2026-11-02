package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/flock"
)

// HostEntry is a name served because someone added it on the dashboard or
// through the admin API, next to the hosts in tempeh.yaml.
type HostEntry struct {
	Name  string    `json:"name"` // a host name or *.domain, normalized
	By    string    `json:"by,omitempty"`
	Added time.Time `json:"added"`
}

// maxHosts bounds the names added at runtime.
const maxHosts = 1000

// Hosts holds the names added at runtime. They are read on every request,
// so Names takes no lock. Like the bypasses they survive a restart, and
// workers share them through the file or the store.
type Hosts struct {
	mu    sync.Mutex
	m     map[string]HostEntry
	names atomic.Pointer[[]string]
	file  string
	seen  os.FileInfo
	store Store
	ver   int64
}

// NewHosts loads the names from file if it exists. An empty file name keeps
// them in memory.
func NewHosts(file string) (*Hosts, error) {
	h := &Hosts{file: file, m: map[string]HostEntry{}}
	if file != "" {
		m, info, err := readHosts(file)
		if err != nil {
			return nil, err
		}
		h.m, h.seen = m, info
	}
	h.publish()
	return h, nil
}

func readHosts(file string) (map[string]HostEntry, os.FileInfo, error) {
	m := map[string]HostEntry{}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	info, err := os.Stat(file)
	return m, info, err
}

func (h *Hosts) publish() {
	names := make([]string, 0, len(h.m))
	for n := range h.m {
		names = append(names, n)
	}
	sort.Strings(names)
	h.names.Store(&names)
}

// Names lists the names added, sorted. A nil Hosts has none.
func (h *Hosts) Names() []string {
	if h == nil {
		return nil
	}
	return *h.names.Load()
}

// List returns the entries, sorted by name.
func (h *Hosts) List() []HostEntry {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]HostEntry, 0, len(h.m))
	for _, e := range h.m {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b HostEntry) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return out
}

// Add adds names; one already there keeps when and by whom it was added.
func (h *Hosts) Add(entries ...HostEntry) error {
	return h.change(func(m map[string]HostEntry) error {
		n := len(m)
		for _, e := range entries {
			if _, ok := m[e.Name]; !ok {
				n++
			}
		}
		if n > maxHosts {
			return fmt.Errorf("at most %d names", maxHosts)
		}
		for _, e := range entries {
			if _, ok := m[e.Name]; !ok {
				m[e.Name] = e
			}
		}
		return nil
	}, entries, nil)
}

// Remove takes a name off. It reports whether it was there.
func (h *Hosts) Remove(name string) (bool, error) {
	h.mu.Lock()
	_, ok := h.m[name]
	h.mu.Unlock()
	if !ok {
		return false, nil
	}
	return true, h.change(func(m map[string]HostEntry) error {
		delete(m, name)
		return nil
	}, nil, []string{name})
}

// change applies edit to the file, under its lock, with the other workers'
// changes; with a store, it puts and deletes the fields instead.
func (h *Hosts) change(edit func(map[string]HostEntry) error, put []HostEntry, del []string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.store != nil {
		if err := edit(clone(h.m)); err != nil {
			return err
		}
		if len(del) > 0 {
			if err := h.store.Delete(del...); err != nil {
				return err
			}
		}
		var pairs []string
		for _, e := range put {
			if _, ok := h.m[e.Name]; ok {
				continue
			}
			data, err := json.Marshal(e)
			if err != nil {
				return err
			}
			pairs = append(pairs, e.Name, string(data))
		}
		if len(pairs) > 0 {
			if err := h.store.Put(pairs...); err != nil {
				return err
			}
		}
		return h.reloadShared(true)
	}
	if h.file == "" {
		if err := edit(h.m); err != nil {
			return err
		}
		h.publish()
		return nil
	}
	unlock, err := flock.Lock(h.file + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	m, _, err := readHosts(h.file)
	if err != nil {
		return err
	}
	if err := edit(m); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(h.file, data, 0o640); err != nil {
		return err
	}
	h.m = m
	if info, err := os.Stat(h.file); err == nil {
		h.seen = info
	}
	h.publish()
	return nil
}

func clone(m map[string]HostEntry) map[string]HostEntry {
	out := make(map[string]HostEntry, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// Refresh picks up what other workers changed.
func (h *Hosts) Refresh() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.store != nil {
		return h.reloadShared(false)
	}
	if h.file == "" {
		return nil
	}
	info, err := os.Stat(h.file)
	if errors.Is(err, os.ErrNotExist) {
		info, err = nil, nil
	}
	if err != nil || sameFile(h.seen, info) {
		return err
	}
	m, info, err := readHosts(h.file)
	if err != nil {
		return err
	}
	h.m, h.seen = m, info
	h.publish()
	return nil
}

// Share moves the names to st, for workers on different hosts.
func (h *Hosts) Share(st Store) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	ver, err := st.Version()
	if err != nil {
		return err
	}
	if ver == 0 && len(h.m) > 0 {
		var pairs []string
		for name, e := range h.m {
			data, err := json.Marshal(e)
			if err != nil {
				return err
			}
			pairs = append(pairs, name, string(data))
		}
		if err := st.Put(pairs...); err != nil {
			return err
		}
	}
	h.store = st
	return h.reloadShared(true)
}

func (h *Hosts) reloadShared(always bool) error {
	if !always {
		ver, err := h.store.Version()
		if err != nil || ver == h.ver {
			return err
		}
	}
	fields, ver, err := h.store.Load()
	if err != nil {
		return err
	}
	m := map[string]HostEntry{}
	for name, v := range fields {
		var e HostEntry
		if json.Unmarshal([]byte(v), &e) == nil && e.Name == name && len(m) < maxHosts {
			m[name] = e
		}
	}
	h.m, h.ver = m, ver
	h.publish()
	return nil
}
