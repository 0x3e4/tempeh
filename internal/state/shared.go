package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"sync"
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
	// DeleteIf removes each field (field, value, field, value, ...) that
	// still holds its value, in one step, changing the version once if
	// any was.
	DeleteIf(pairs ...string) error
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
	data, _ := json.Marshal(&Ban{ID: ban.ID, Kind: ban.Kind, Value: ban.Value, Reason: ban.Reason, Country: ban.Country,
		Created: ban.Created, Expires: ban.Expires})
	return string(data)
}

// loadShared reads the bans from the store, with their hits.
func (b *Bans) loadShared() ([]*Ban, map[string]string, int64, error) {
	fields, ver, err := b.store.Load()
	if err != nil {
		return nil, nil, 0, err
	}
	if pairs := b.tombs.sweep(fields); len(pairs) > 0 {
		_ = b.store.DeleteIf(pairs...) // removed here, given back by a worker that found the loss later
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
// worker shared it (storeLost): it is at 0 while this worker read it at
// another version, or holds bans, which once shared it only has from the
// store (b.ver alone can be 0 still: updateShared keeps the version it
// read before writing); or another worker wrote it first after the loss.
func (b *Bans) lost(ver int64) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return storeLost(b.ver, ver, len(b.byID) > 0)
}

// tombLife is how long a table remembers what it removed after it found
// its store lost. The workers that find the loss after it, within a sync
// or a few, give the store what it lacks of theirs, a removed entry with
// it; the worker that removed it takes it out again.
const tombLife = time.Minute

// tombs are the removals a table made within tombLife of finding its
// store lost: key and the value it removed, until when.
type tombs struct {
	mu     sync.Mutex
	lostAt time.Time
	m      map[string]tomb
}

type tomb struct {
	value string
	until time.Time
}

// lost records that the table found its store lost.
func (t *tombs) lost() {
	t.mu.Lock()
	t.lostAt = time.Now()
	t.mu.Unlock()
}

// removed records a removal of key, which held value, if the store was
// found lost within tombLife.
func (t *tombs) removed(key, value string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if t.lostAt.IsZero() || now.Sub(t.lostAt) > tombLife {
		return
	}
	if t.m == nil {
		t.m = map[string]tomb{}
	}
	t.m[key] = tomb{value, now.Add(tombLife)}
}

// forget drops the tombs of keys this worker sets again: an entry set on
// purpose is no removal to defend, even with the value removed (a rule
// mode set back).
func (t *tombs) forget(keys ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range keys {
		delete(t.m, k)
	}
}

// sweep takes out of fields, as the store holds them, what this worker
// removed and another gave back, still with the value removed (one set
// again since is a new entry), and returns those pairs for DeleteIf.
func (t *tombs) sweep(fields map[string]string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var pairs []string
	now := time.Now()
	for k, tb := range t.m {
		if now.After(tb.until) {
			delete(t.m, k)
			continue
		}
		if v, ok := fields[k]; ok && v == tb.value {
			pairs = append(pairs, k, v)
			delete(fields, k)
		}
	}
	return pairs
}

// StoreLost reports whether a Store read at version last is, at version
// ver, one that lost its data since, for tables kept outside this package.
func StoreLost(last, ver int64) bool { return storeLost(last, ver, false) }

// LostPairs is lostPairs, for tables kept outside this package.
func LostPairs(have, mine map[string]string) []string { return lostPairs(have, mine) }

// lostPairs is what a worker gives a store that lost its data, from its
// own table (key: stored value): what the store lacks. That is all of it
// when the store is empty; when another worker wrote first after the
// loss, it gave the store its own table, whose values may be newer.
func lostPairs(have, mine map[string]string) []string {
	var pairs []string
	for k, v := range mine {
		if _, ok := have[k]; !ok {
			pairs = append(pairs, k, v)
		}
	}
	return pairs
}

// reloadShared does refreshShared; caller holds saveMu.
func (b *Bans) reloadShared(always bool) error {
	if !always {
		ver, err := b.store.Version()
		if err != nil || ver == b.ver && !b.lost(ver) {
			return err
		}
	}
	list, records, ver, err := b.loadShared()
	if err != nil {
		return err
	}
	if b.lost(ver) {
		// The store lost its data (Redis restarted without it): give it
		// what it lacks of ours rather than lifting every ban, and take
		// what the others gave it.
		b.tombs.lost()
		have, mine := map[string]string{}, map[string]string{}
		for id, r := range records {
			have[banField+id] = r
		}
		b.mu.RLock()
		for id, ban := range b.byID {
			mine[banField+id] = banRecord(ban)
		}
		b.mu.RUnlock()
		if err := b.store.Put(lostPairs(have, mine)...); err != nil {
			return err
		}
		if list, _, ver, err = b.loadShared(); err != nil {
			return err
		}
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
	for id, r := range before {
		if _, ok := b.byID[id]; !ok {
			dels = append(dels, banField+id, hitsField+id)
			b.tombs.removed(banField+id, r)
		}
	}
	b.mu.Unlock()
	b.ver = ver
	for i := 0; i < len(puts); i += 2 {
		b.tombs.forget(puts[i])
	}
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
	if storeLost(r.ver, ver, false) {
		// The store lost its data: give it what it lacks of ours, and
		// take what the others gave it.
		r.tombs.lost()
		mine := map[string]string{}
		for id, mode := range r.m {
			mine[id] = string(mode)
		}
		if err := r.store.Put(lostPairs(fields, mine)...); err != nil {
			return false, err
		}
		if fields, ver, err = r.store.Load(); err != nil {
			return false, err
		}
	}
	if pairs := r.tombs.sweep(fields); len(pairs) > 0 {
		_ = r.store.DeleteIf(pairs...) // removed here, given back by a worker that found the loss later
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
	b.store, b.sharedAt = st, b.now()
	b.puts, b.dels = map[netip.Prefix]BlockEntry{}, map[netip.Prefix]bool{}
	b.mu.Unlock()
}

// readyGrace is how long a worker just started holds its list back while
// the store does not answer: shorter than an enforcer keeps a worker's
// last list (two minutes), so the kernel keeps what it had meanwhile;
// after it, Redis is down and the worker's own list is all there is.
const readyGrace = 30 * time.Second

// Ready reports whether the list may be given to an enforcer: not
// shared, read from the store once, or the store has not answered for
// readyGrace since Share. Before, a worker just started knows only its
// own escalations, and an enforcer that took its list for the cluster's
// would lift the others' (GET /v1/blocklist answers 503 meanwhile).
func (b *Blocklist) Ready() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.store == nil || b.loaded || b.now().Sub(b.sharedAt) > readyGrace
}

// epochGap is the jump in a store's version past which it is a new one:
// a version only counts up by one a write, and a store that lost its data
// starts at a random number below 2^62 (cluster.Set).
const epochGap = 1 << 32

// storeLost reports whether a store read at version last is now, at
// version ver, another one: it lost its data (Redis started again
// without it) since. At 0 it was emptied, or it is a store never written
// that this worker holds entries of (held); at a version below last, or
// far above it, another worker wrote it first after the loss. Every
// worker sees this for itself, whoever wrote first.
func storeLost(last, ver int64, held bool) bool {
	switch {
	case ver == 0:
		return last != 0 || held
	case last == 0:
		return false
	}
	return ver < last || ver-last > epochGap
}

// lost reports whether the store, at version ver, lost its data since this
// worker last read it. Caller holds mu.
func (b *Blocklist) lost(ver int64) bool {
	return storeLost(b.ver, ver, len(b.synced) > 0)
}

// restore puts every live escalation this worker holds, its own and those
// it took from the store, into what the next write gives the store.
// Caller holds mu.
func (b *Blocklist) restore(now time.Time) {
	for p, e := range b.m {
		if e.Source != "reputation" || b.dels[p] || !e.Expires.IsZero() && now.After(e.Expires) {
			continue
		}
		if _, ok := b.puts[p]; !ok {
			b.puts[p] = e
		}
	}
}

// take reports whether this worker takes an escalation from the store: of
// a range it may escalate, expiring within MaxTTL. One expiring later is
// no escalation's (capping it would only move its end on at every read).
func (b *Blocklist) take(e BlockEntry, now time.Time) bool {
	return (b.Accept == nil || b.Accept(e.Prefix)) &&
		(b.MaxTTL <= 0 || e.Expires.Sub(now) <= b.MaxTTL)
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
//
// The store's version is read before writing: a write gives a store that
// lost its data (Redis started again without it) a version again, and the
// loss would go unseen. Every worker would then take the store, holding
// only what was just written, for the cluster's list and drop the rest.
// A worker that finds the store lost gives it every live escalation it
// holds, in this same write, and drops nothing in that round.
func (b *Blocklist) Exchange() error {
	b.mu.Lock()
	st := b.store
	b.mu.Unlock()
	if st == nil {
		return nil
	}
	before, err := st.Version()
	if err != nil {
		return err
	}
	b.mu.Lock()
	lost := b.lost(before)
	if lost {
		b.restore(b.now())
	}
	puts, dels := b.puts, b.dels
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
	err = st.Put(pairs...)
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
		// Still read what the others hold: a Redis that refuses writes
		// (out of memory, a read-only replica) can still be read, and
		// what was queued again is pending, so it is not dropped.
		_ = b.read(st, lost, false)
		return err
	}
	return b.read(st, lost, len(puts)+len(dels) > 0)
}

// read takes what the store holds after a write (wrote: it changed it),
// in a round that found the store lost or not.
func (b *Blocklist) read(st Store, lost, wrote bool) error {
	ver, err := st.Version()
	if err != nil {
		return err
	}
	b.mu.Lock()
	unchanged := b.loaded && ver == b.ver && !wrote
	b.mu.Unlock()
	if unchanged {
		return nil
	}
	stored, ver, err := st.Load()
	if err != nil {
		return err
	}
	now := b.now()
	expired := map[string]string{}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !lost && b.lost(ver) {
		// Lost between the version read and the write, which made the
		// store anew: give it ours next time, and keep what we hold.
		b.restore(now)
		return nil
	}
	b.ver, b.loaded = ver, true
	refused := map[netip.Prefix]bool{}
	defer func() { b.refused = refused }()
	seen := map[netip.Prefix]bool{}
	changed := false
	for f, v := range stored {
		var e BlockEntry
		if json.Unmarshal([]byte(v), &e) != nil || !escalated(f, e) || e.Expires.IsZero() {
			continue
		}
		if now.After(e.Expires) {
			expired[f] = v
			continue
		}
		seen[e.Prefix] = true // even if not taken: not a removal
		if !b.take(e, now) {
			refused[e.Prefix] = true
			continue
		}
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
		// isn't now. Not in a round that found the store lost: the
		// others have not given it theirs yet.
		if !lost && b.synced[p] && !seen[p] {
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
	if len(expired) > 0 && b.cleaning.CompareAndSwap(false, true) {
		// Only what is still the expired entry: another worker may have
		// escalated the address again since this read. One cleanup at a
		// time, in batches that change the version once each.
		go func() {
			defer b.cleaning.Store(false)
			pairs := make([]string, 0, 2*min(len(expired), cleanBatch))
			for f, v := range expired {
				if pairs = append(pairs, f, v); len(pairs) == 2*cleanBatch {
					_ = st.DeleteIf(pairs...)
					pairs = pairs[:0]
				}
			}
			_ = st.DeleteIf(pairs...)
		}()
	}
	return nil
}

// cleanBatch is how many expired entries one DeleteIf removes.
const cleanBatch = 500
