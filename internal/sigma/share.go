package sigma

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
)

// With several workers, each counts its share of a correlation's events;
// shared through the cluster (ShareCorrelations), every worker adds the
// others' counts to its own, as it does for clients and swarms.

// sharing is set once the correlation counts are shared.
var sharing atomic.Bool

// Correlations is the cluster table of every correlation's counts.
var Correlations cluster.Table = corrTable{}

// ShareCorrelations starts recording what changed, for the cluster. Call
// it before the first request.
func ShareCorrelations() { sharing.Store(true) }

type corrTable struct{}

// defID names a correlation's counts the same on every worker: a hash of
// its definition.
func defID(def string) string {
	sum := sha256.Sum256([]byte(def))
	return hex.EncodeToString(sum[:8])
}

// maxSharedValues bounds the distinct values a bucket hands the others.
const maxSharedValues = 512

// Export implements cluster.Table: this worker's counts of the groups
// that changed since the last call.
func (corrTable) Export(now time.Time) []cluster.Entry {
	var out []cluster.Entry
	for _, s := range registeredStates() {
		s.mu.Lock()
		for group := range s.dirty {
			g := s.groups[group]
			if g == nil {
				continue
			}
			out = append(out, cluster.Entry{Key: s.id + "|" + group, Value: g.encode(),
				Until: time.Unix(0, g.touched).Add(s.span)})
		}
		clear(s.dirty)
		s.mu.Unlock()
	}
	return out
}

// Import implements cluster.Table: the other workers' counts of a group.
// A group only they saw is added, so the next request of it here counts
// theirs from the start.
func (corrTable) Import(key string, others [][]byte, _ int64, now time.Time) {
	id, group, ok := strings.Cut(key, "|")
	if !ok {
		return
	}
	s := stateByID(id)
	if s == nil {
		return
	}
	o := &corrGroup{}
	for _, v := range others {
		var w corrGroup
		if w.decode(v) {
			o.merge(&w)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.groups[group]
	if g == nil {
		if len(s.groups) >= maxGroups {
			s.evict(now.UnixNano(), s.span)
		}
		g = &corrGroup{touched: o.touched}
		s.groups[group] = g
	}
	g.others = o
}

// merge adds another worker's counts to g (the others' view).
func (g *corrGroup) merge(w *corrGroup) {
	for i := range w.buckets {
		b := &w.buckets[i]
		if b.count == 0 {
			continue
		}
		slot := &g.buckets[b.id%corrBuckets]
		switch {
		case slot.id == b.id && slot.count > 0:
			slot.count += b.count
			for v := range b.values {
				if slot.values == nil {
					slot.values = map[uint64]struct{}{}
				}
				slot.values[v] = struct{}{}
			}
		case slot.count == 0 || slot.id < b.id:
			*slot = *b
		}
	}
	if len(w.last) > len(g.last) {
		g.last = append(g.last, make([]int64, len(w.last)-len(g.last))...)
	}
	for i, t := range w.last {
		g.last[i] = max(g.last[i], t)
	}
	g.touched = max(g.touched, w.touched)
}

// encode writes this worker's own counts: when it last saw the group, its
// buckets (id, count, value hashes) and when each counted rule last
// matched.
func (g *corrGroup) encode() []byte {
	b := binary.AppendVarint(nil, g.touched)
	n := 0
	for i := range g.buckets {
		if g.buckets[i].count > 0 {
			n++
		}
	}
	b = binary.AppendUvarint(b, uint64(n))
	for i := range g.buckets {
		bk := &g.buckets[i]
		if bk.count == 0 {
			continue
		}
		b = binary.AppendVarint(b, bk.id)
		b = binary.AppendUvarint(b, uint64(bk.count))
		nv := min(len(bk.values), maxSharedValues)
		b = binary.AppendUvarint(b, uint64(nv))
		for v := range bk.values {
			if nv--; nv < 0 {
				break
			}
			b = binary.BigEndian.AppendUint64(b, v)
		}
	}
	b = binary.AppendUvarint(b, uint64(len(g.last)))
	for _, t := range g.last {
		b = binary.AppendVarint(b, t)
	}
	return b
}

// decode reads what encode wrote; false for anything else.
func (g *corrGroup) decode(b []byte) bool {
	r := &varReader{b: b}
	g.touched = r.varint()
	n := r.uvarint()
	if n > corrBuckets {
		return false
	}
	for range n {
		id, count, nv := r.varint(), r.uvarint(), r.uvarint()
		if r.bad || id < 0 || count > 1<<31 || nv > maxSharedValues || uint64(len(r.b)) < nv*8 {
			return false
		}
		bk := corrBucket{id: id, count: int(count)}
		if nv > 0 {
			bk.values = make(map[uint64]struct{}, nv)
			for range nv {
				bk.values[binary.BigEndian.Uint64(r.b)] = struct{}{}
				r.b = r.b[8:]
			}
		}
		g.buckets[id%corrBuckets] = bk
	}
	nl := r.uvarint()
	if nl > 64 {
		return false
	}
	g.last = make([]int64, nl)
	for i := range g.last {
		g.last[i] = r.varint()
	}
	return !r.bad && len(r.b) == 0
}

type varReader struct {
	b   []byte
	bad bool
}

func (r *varReader) varint() int64 {
	v, n := binary.Varint(r.b)
	if n <= 0 {
		r.bad = true
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *varReader) uvarint() uint64 {
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.bad = true
		return 0
	}
	r.b = r.b[n:]
	return v
}
