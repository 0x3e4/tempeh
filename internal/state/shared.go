package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// Store is a set of fields every worker shares (cluster.Set): bans and
// rule modes live there instead of in files when the workers run on
// different hosts.
// ErrNotShared refuses a change while a cluster is configured and its store
// has not answered yet: made to this worker's file alone, it would be lost
// when the store is attached.
var ErrNotShared = errors.New("not shared yet: Redis has not answered, try again once it does")

type Store interface {
	// Load returns every field and the version they are at.
	Load() (map[string]string, int64, error)
	// Version changes whenever a field is set or removed; 0 for a set
	// never written.
	Version() (int64, error)
	Put(pairs ...string) error
	Delete(fields ...string) error
	// IncrBy adds to a counter field without changing the version.
	IncrBy(field string, n int64) error
}

// Fields of the bans in a Store: one per ban and one for its hits.
const (
	banField  = "ban:"
	hitsField = "hits:"
)

// Pend marks the bans as waiting for their store (cluster.redis is set and
// Redis has not answered yet). Until Share, changes are refused with
// ErrNotShared: a ban made in this worker's file alone would be dropped
// when the store, holding the other workers' bans, is attached.
func (b *Bans) Pend() {
	b.saveMu.Lock()
	b.pending = b.store == nil
	b.saveMu.Unlock()
}

// Share keeps the bans in st from now on. A store never written gets the
// bans this worker has (from its file), so a cluster moving to a store
// keeps them.
func (b *Bans) Share(st Store) error {
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	ver, err := st.Version()
	if err != nil {
		return err
	}
	if ver == 0 {
		var pairs []string
		b.mu.RLock()
		for id, ban := range b.byID {
			pairs = append(pairs, banField+id, banRecord(ban))
		}
		b.mu.RUnlock()
		if err := st.Put(pairs...); err != nil {
			return err
		}
	}
	b.store, b.pending = st, false
	return b.reloadShared(true)
}

// banRecord is a ban as stored, without the hits (they have a field of
// their own).
func banRecord(ban *Ban) string {
	data, _ := json.Marshal(&Ban{ID: ban.ID, Kind: ban.Kind, Value: ban.Value, Reason: ban.Reason,
		Created: ban.Created, Expires: ban.Expires})
	return string(data)
}

// loadShared reads the bans from the store, with their hits.
func (b *Bans) loadShared() ([]*Ban, map[string]string, int64, error) {
	fields, ver, err := b.store.Load()
	if err != nil {
		return nil, nil, 0, err
	}
	records := map[string]string{}
	var list []*Ban
	for f, v := range fields {
		id, ok := strings.CutPrefix(f, banField)
		if !ok {
			continue
		}
		var ban Ban
		if err := json.Unmarshal([]byte(v), &ban); err != nil || ban.init() != nil || ban.ID != id {
			continue // not one of ours; the others still apply
		}
		ban.Hits, _ = strconv.ParseUint(fields[hitsField+id], 10, 64)
		records[id] = v
		list = append(list, &ban)
	}
	return list, records, ver, nil
}

// refreshShared reloads the bans if the store changed (or always, for
// the hits).
func (b *Bans) refreshShared(always bool) error {
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	return b.reloadShared(always)
}

// lost reports whether the store, at version ver, lost its data since this
// worker shared it: it is at 0 (never written, or Redis started again
// without its data) while this worker read it at another version, or
// holds bans, which once shared it only has from the store. (b.ver alone
// can be 0 still: updateShared keeps the version it read before writing.)
func (b *Bans) lost(ver int64) bool {
	if ver != 0 {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.ver != 0 || len(b.byID) > 0
}

// reloadShared does refreshShared; caller holds saveMu.
func (b *Bans) reloadShared(always bool) error {
	if !always {
		ver, err := b.store.Version()
		if err != nil || ver == b.ver && !b.lost(ver) {
			return err
		}
	}
	list, _, ver, err := b.loadShared()
	if err != nil {
		return err
	}
	if b.lost(ver) {
		// The store lost its data (Redis restarted without it): give it
		// ours rather than lifting every ban.
		var pairs []string
		b.mu.RLock()
		for id, ban := range b.byID {
			pairs = append(pairs, banField+id, banRecord(ban))
		}
		b.mu.RUnlock()
		b.ver = 0
		return b.store.Put(pairs...)
	}
	b.mu.Lock()
	changed := b.replace(list)
	b.mu.Unlock()
	b.ver = ver
	if changed {
		b.changed()
	}
	return nil
}

// updateShared is update with a store: fn sees the bans as the store holds
// them, and what it changed is written back. Caller holds saveMu.
func (b *Bans) updateShared(fn func(m map[string]*Ban) bool) error {
	list, before, ver, err := b.loadShared()
	if err != nil {
		return err
	}
	if b.lost(ver) {
		// The store lost its data since this worker last read it: give it
		// ours first, as a refresh would, or this change would be all the
		// store holds and every other ban would be lifted on every worker.
		if err := b.reloadShared(true); err != nil {
			return err
		}
		if list, before, ver, err = b.loadShared(); err != nil {
			return err
		}
	}
	b.mu.Lock()
	changed := b.replace(list)
	if b.apply(fn) {
		changed = true
	}
	var puts, dels []string
	for id, ban := range b.byID {
		if r := banRecord(ban); before[id] != r {
			puts = append(puts, banField+id, r)
		}
	}
	for id := range before {
		if _, ok := b.byID[id]; !ok {
			dels = append(dels, banField+id, hitsField+id)
		}
	}
	b.mu.Unlock()
	b.ver = ver
	if err := b.store.Put(puts...); err != nil {
		return err
	}
	if err := b.store.Delete(dels...); err != nil {
		return err
	}
	if changed {
		b.changed()
	}
	return nil
}

// flushShared adds the hits counted here to the store.
func (b *Bans) flushShared() error {
	type pending struct {
		id   string
		hits *atomic.Uint64
		n    uint64
	}
	var ps []pending
	b.mu.RLock()
	for id, ban := range b.byID {
		if n := ban.hits.Swap(0); n > 0 {
			ps = append(ps, pending{id, ban.hits, n})
		}
	}
	b.mu.RUnlock()
	var err error
	for _, p := range ps {
		if e := b.store.IncrBy(hitsField+p.id, int64(p.n)); e != nil {
			p.hits.Add(p.n) // next time
			err = e
		}
	}
	if err != nil {
		return fmt.Errorf("ban hits: %w", err)
	}
	return nil
}

// Share keeps the overrides in st from now on. A store never written gets
// the overrides this worker has (from its file).
func (r *RuleModes) Share(st Store) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ver, err := st.Version()
	if err != nil {
		return err
	}
	if ver == 0 && len(r.m) > 0 {
		var pairs []string
		for id, mode := range r.m {
			pairs = append(pairs, id, string(mode))
		}
		if err := st.Put(pairs...); err != nil {
			return err
		}
	}
	r.store, r.pending = st, false
	_, err = r.reloadShared(true)
	return err
}

// reloadShared reads the overrides from the store if it changed. Caller
// holds mu.
func (r *RuleModes) reloadShared(always bool) (bool, error) {
	if !always {
		ver, err := r.store.Version()
		if err != nil || ver == r.ver {
			return false, err
		}
	}
	fields, ver, err := r.store.Load()
	if err != nil {
		return false, err
	}
	if ver == 0 && r.ver != 0 {
		// The store lost its data: give it ours.
		var pairs []string
		for id, mode := range r.m {
			pairs = append(pairs, id, string(mode))
		}
		r.ver = 0
		return false, r.store.Put(pairs...)
	}
	m := map[string]engine.Mode{}
	for id, mode := range fields {
		if validMode(engine.Mode(mode)) {
			m[id] = engine.Mode(mode)
		}
	}
	r.ver = ver
	if maps.Equal(m, r.m) {
		return false, nil
	}
	r.m = m
	return true, nil
}

// Share passes this worker's escalations on through st and takes the
// others', every time Exchange runs, so `tempeh enforce` on every host
// blocks what any worker escalated.
func (b *Blocklist) Share(st Store) {
	b.mu.Lock()
	b.store = st
	b.puts, b.dels = map[netip.Prefix]BlockEntry{}, map[netip.Prefix]bool{}
	b.mu.Unlock()
}

// escalated reports whether e, stored under field, is what a worker's
// Add makes: a client's address or /64 escalated for its reputation.
// Anything else, a 0.0.0.0/0 in particular, would block far more than one
// client on every host.
func escalated(field string, e BlockEntry) bool {
	p := e.Prefix
	return p.IsValid() && field == p.String() && e.Source == "reputation" && p == KernelPrefix(p.Addr())
}

// Exchange writes what changed here and reads what changed elsewhere.
func (b *Blocklist) Exchange() error {
	b.mu.Lock()
	st, puts, dels := b.store, b.puts, b.dels
	if st == nil {
		b.mu.Unlock()
		return nil
	}
	b.puts, b.dels = map[netip.Prefix]BlockEntry{}, map[netip.Prefix]bool{}
	b.mu.Unlock()
	var pairs, fields []string
	for p, e := range puts {
		data, _ := json.Marshal(e)
		pairs = append(pairs, p.String(), string(data))
	}
	for p := range dels {
		fields = append(fields, p.String())
	}
	err := st.Put(pairs...)
	if err == nil {
		err = st.Delete(fields...)
	}
	if err != nil {
		b.mu.Lock() // again next time, unless changed since
		for p, e := range puts {
			if _, ok := b.puts[p]; !ok && !b.dels[p] {
				b.puts[p] = e
			}
		}
		for p := range dels {
			if _, ok := b.puts[p]; !ok {
				b.dels[p] = true
			}
		}
		b.mu.Unlock()
		return err
	}
	ver, err := st.Version()
	if err != nil || ver == b.ver && len(puts)+len(dels) == 0 {
		return err
	}
	fields2, ver, err := st.Load()
	if err != nil {
		return err
	}
	now := b.now()
	var expired []string
	b.mu.Lock()
	defer b.mu.Unlock()
	if ver == 0 && b.ver != 0 {
		// The store lost its data: give it ours next time.
		for p, e := range b.m {
			if e.Source == "reputation" {
				b.puts[p] = e
			}
		}
		b.ver = 0
		return nil
	}
	b.ver = ver
	seen := map[netip.Prefix]bool{}
	changed := false
	for f, v := range fields2 {
		var e BlockEntry
		if json.Unmarshal([]byte(v), &e) != nil || !escalated(f, e) {
			continue
		}
		if !e.Expires.IsZero() && now.After(e.Expires) {
			expired = append(expired, f)
			continue
		}
		seen[e.Prefix] = true
		if b.dels[e.Prefix] {
			continue // removed here since
		}
		old, ok := b.m[e.Prefix]
		if !ok || old.Expires.Before(e.Expires) {
			if !ok && len(b.m) >= b.max {
				b.evict(now)
			}
			b.m[e.Prefix] = e
			changed = changed || !ok || e.Expires.Sub(old.Expires) > time.Minute
		}
		b.synced[e.Prefix] = true
	}
	for p := range b.m {
		// Removed by another worker: it was in the store before, and
		// isn't now.
		if b.synced[p] && !seen[p] {
			if _, pending := b.puts[p]; !pending {
				delete(b.m, p)
				delete(b.synced, p)
				changed = true
			}
		}
	}
	if changed {
		b.bump()
	}
	if len(expired) > 0 {
		go st.Delete(expired...)
	}
	return nil
}
