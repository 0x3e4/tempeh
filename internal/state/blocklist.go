package state

import (
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/onion"
)

// BlockEntry is an address range that should be dropped in the kernel,
// before TCP and TLS handshakes cost anything.
type BlockEntry struct {
	Prefix  netip.Prefix `json:"prefix"`
	Expires time.Time    `json:"expires,omitzero"` // zero: until removed
	Reason  string       `json:"reason,omitempty"`
	Source  string       `json:"source"` // "reputation" or "ban:<id>"
}

// Blocklist holds the entries tempeh escalated to the kernel. Consumers
// (the enforcer) wait for changes with Snapshot's channel, which is closed
// whenever the list changes.
type Blocklist struct {
	mu      sync.Mutex
	m       map[netip.Prefix]BlockEntry
	max     int
	version uint64
	changed chan struct{}
	now     func() time.Time

	// With Share: the store, its version as last read, what changed here
	// since the last Exchange, and the entries the store had.
	store    Store
	ver      int64
	puts     map[netip.Prefix]BlockEntry
	dels     map[netip.Prefix]bool
	synced   map[netip.Prefix]bool
	loaded   bool                  // the store was read once: the list is the cluster's
	refused  map[netip.Prefix]bool // in the store, not taken here (take)
	sharedAt time.Time             // when Share was called
	cleaning atomic.Bool

	// Accept says whether this worker may escalate a range
	// (kernel.never_escalate), for entries taken from the store; nil:
	// any. An entry from the store expiring more than MaxTTL from now is
	// not taken (0: none is left out). Both set before Share.
	Accept func(netip.Prefix) bool
	MaxTTL time.Duration
}

// NewBlocklist keeps up to max entries.
func NewBlocklist(max int) *Blocklist {
	return &Blocklist{m: map[netip.Prefix]BlockEntry{}, max: max, version: 1,
		changed: make(chan struct{}), now: time.Now, synced: map[netip.Prefix]bool{}}
}

// bump marks a change and wakes waiters. Caller holds mu.
func (b *Blocklist) bump() {
	b.version++
	close(b.changed)
	b.changed = make(chan struct{})
}

// Bump signals a change in another source of entries (bans).
func (b *Blocklist) Bump() {
	b.mu.Lock()
	b.bump()
	b.mu.Unlock()
}

// Add blocks p for ttl and reports whether p was newly added. Re-adding an
// entry extends it; small extensions don't count as a change, so a client
// that keeps arriving (while no enforcer runs) doesn't wake consumers on
// every request.
func (b *Blocklist) Add(p netip.Prefix, ttl time.Duration, reason string) (added bool) {
	now := b.now()
	exp := now.Add(ttl)
	b.mu.Lock()
	defer b.mu.Unlock()
	old, exists := b.m[p]
	if exists && now.After(old.Expires) {
		exists = false // expired but not yet pruned: this is a new block
	}
	if exists && exp.Sub(old.Expires) < ttl/4 {
		return false
	}
	if !exists && len(b.m) >= b.max {
		b.evict(now)
	}
	b.m[p] = BlockEntry{Prefix: p, Expires: exp, Reason: reason, Source: "reputation"}
	if b.puts != nil {
		b.puts[p] = b.m[p]
		delete(b.dels, p)
	}
	b.bump()
	return !exists
}

// evict drops expired entries, or else the one expiring soonest.
func (b *Blocklist) evict(now time.Time) {
	var victim netip.Prefix
	var soonest time.Time
	for p, e := range b.m {
		if now.After(e.Expires) {
			delete(b.m, p)
			continue
		}
		if soonest.IsZero() || e.Expires.Before(soonest) {
			victim, soonest = p, e.Expires
		}
	}
	if len(b.m) >= b.max {
		delete(b.m, victim)
	}
}

// Remove deletes an entry.
func (b *Blocklist) Remove(p netip.Prefix) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.m[p]; !ok {
		if !b.refused[p] || b.dels == nil {
			return false
		}
		// Not enforced here, but by the workers that took it (a config
		// of their own): removed from the store for them.
		delete(b.refused, p)
		b.dels[p] = true
		return true
	}
	delete(b.m, p)
	if b.dels != nil {
		b.dels[p] = true
		delete(b.puts, p)
	}
	b.bump()
	return true
}

// Snapshot returns the current version, the live entries (sorted) and a
// channel that is closed on the next change.
func (b *Blocklist) Snapshot() (uint64, []BlockEntry, <-chan struct{}) {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]BlockEntry, 0, len(b.m))
	for p, e := range b.m {
		if now.After(e.Expires) {
			delete(b.m, p) // expiry needs no bump: kernel entries time out themselves
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix.String() < out[j].Prefix.String() })
	return b.version, out, b.changed
}

// Len returns the number of entries, including not yet pruned expired ones.
func (b *Blocklist) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.m)
}

// KernelPrefix is the range that blocks a client in the kernel: the
// address itself for IPv4, the /64 for IPv6 (the unit tempeh tracks), the
// address of a Tor circuit (which the kernel never sees: never escalated).
func KernelPrefix(a netip.Addr) netip.Prefix {
	if a = a.Unmap(); a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	return onion.Prefix(a, 64)
}

// Gen is the blocklist's version, grown with every change: the dashboard's
// live stream watches it. A nil Blocklist has none.
func (b *Blocklist) Gen() uint64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.version
}
