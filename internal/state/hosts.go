package state

import (
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"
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

// Hosts holds the names added at runtime. Names is read on every request.
type Hosts struct {
	r     *Records[HostEntry]
	names atomic.Pointer[[]string]
}

// NewHosts loads the names from file if it exists. An empty file name keeps
// them in memory.
func NewHosts(file string) (*Hosts, error) {
	h := &Hosts{}
	r, err := newRecords(file, maxHosts, func(name string, e HostEntry) bool { return e.Name == name },
		func(m map[string]HostEntry) {
			names := make([]string, 0, len(m))
			for n := range m {
				names = append(names, n)
			}
			sort.Strings(names)
			h.names.Store(&names)
		})
	if err != nil {
		return nil, err
	}
	h.r = r
	return h, nil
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
	out := make([]HostEntry, 0)
	for _, e := range h.r.Snapshot() {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b HostEntry) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Add adds names; one already there keeps when and by whom it was added.
func (h *Hosts) Add(entries ...HostEntry) error {
	m := make(map[string]HostEntry, len(entries))
	for _, e := range entries {
		m[e.Name] = e
	}
	return h.r.Put(m, true)
}

// Remove takes a name off. It reports whether it was there.
func (h *Hosts) Remove(name string) (bool, error) { return h.r.Delete(name) }

// Refresh picks up what other workers changed.
func (h *Hosts) Refresh() error { return h.r.Refresh() }

// Share moves the names to st, for workers on different hosts.
func (h *Hosts) Share(st Store) error { return h.r.Share(st) }

// Pend refuses changes until Share; see Records.Pend.
func (h *Hosts) Pend() { h.r.Pend() }

// Gen grows with every change, here or from another worker: the
// dashboard's live stream watches it. A nil Hosts has none.
func (x *Hosts) Gen() uint64 {
	if x == nil {
		return 0
	}
	return x.r.Gen()
}
