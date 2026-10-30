package swarm

import (
	"encoding/binary"
	"hash/maphash"
	"math"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
)

// hash feeds the distinct counts, which other workers merge: the same
// address or URI must hash the same on each (cluster.SetHashKey).
func hash(b []byte) uint64 { return cluster.Hash(b) }

func (sh *shard) touch(k key) {
	if sh.dirty != nil {
		sh.dirty[k] = true
	}
}

func (b *bucket) merge(o *bucket) {
	b.requests += o.requests
	b.cookies += o.cookies
	b.referers += o.referers
	b.cleared += o.cleared
	b.returning += o.returning
	b.blocked += o.blocked
	b.cost += o.cost
	b.ips = *b.ips.union(&o.ips)
	b.uris = *b.uris.union(&o.uris)
}

// idle: no request on any worker in the last two minutes and no penalty
// left.
func (e *entry) idle(minute int64, now time.Time, halfLife time.Duration) bool {
	if e.minute >= minute-1 || decayed(e.penalty, e.penaltyAt, now, halfLife) > 0 {
		return false
	}
	o := e.others
	return o == nil || o.minute < minute-1 && decayed(o.penalty, o.penaltyAt, now, halfLife) == 0
}

// Share starts recording what changed, for Export. Call it before the
// first Observe.
func (t *Tracker) Share() {
	t.shared = true
	for i := range t.shards {
		t.shards[i].dirty = map[key]bool{}
	}
}

func (k key) String() string { return k.id + "@" + k.host }

// Export implements cluster.Table: this worker's counts of the swarms
// changed since the last call.
func (t *Tracker) Export(now time.Time) []cluster.Entry {
	var out []cluster.Entry
	minute := now.Unix() / 60
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for k := range sh.dirty {
			e := sh.m[k]
			if e == nil {
				continue
			}
			rotate(e, minute)
			until := now.Add(2 * time.Minute)
			if p := decayed(e.penalty, e.penaltyAt, now, t.halfLife); p > 0 {
				until = maxTime(until, now.Add(time.Duration(float64(t.halfLife)*math.Log2(p/0.5))))
			}
			out = append(out, cluster.Entry{Key: k.String(), Value: encodeEntry(e), Until: until})
		}
		clear(sh.dirty)
		sh.mu.Unlock()
	}
	return out
}

// Import implements cluster.Table: the other workers' counts of a swarm.
// A swarm only they saw is added, so Top lists it here too.
func (t *Tracker) Import(name string, vals [][]byte, _ int64, now time.Time) {
	id, host, ok := strings.Cut(name, "@")
	if !ok {
		return
	}
	k := key{host, id}
	minute := now.Unix() / 60
	o := &entry{minute: minute, penaltyAt: now.UnixNano()}
	var first *entry
	for _, v := range vals {
		var w entry
		if !decodeEntry(v, &w) {
			continue
		}
		if first == nil {
			first = &w
		}
		rotate(&w, minute)
		o.cur.merge(&w.cur)
		o.prev.merge(&w.prev)
		o.penalty += decayed(w.penalty, min(w.penaltyAt, now.UnixNano()), now, t.halfLife)
	}
	sh := &t.shards[maphash.String(t.seed, id)%numShards]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e := sh.m[k]
	if e == nil {
		if first == nil {
			return
		}
		t.evict(sh, now)
		e = &entry{minute: minute, family: first.family, ja4: first.ja4, ua: first.ua}
		sh.m[k] = e
	}
	e.others = o
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

const bucketSize = 7*4 + 2*hllM

func encodeEntry(e *entry) []byte {
	b := make([]byte, 0, 8+2*bucketSize+16+len(e.family)+len(e.ja4)+len(e.ua)+6)
	b = binary.BigEndian.AppendUint64(b, uint64(e.minute))
	for _, bk := range []*bucket{&e.cur, &e.prev} {
		for _, n := range []uint32{bk.requests, bk.cookies, bk.referers, bk.cleared, bk.returning, bk.blocked, bk.cost} {
			b = binary.BigEndian.AppendUint32(b, n)
		}
		b = append(b, bk.ips[:]...)
		b = append(b, bk.uris[:]...)
	}
	b = binary.BigEndian.AppendUint64(b, math.Float64bits(e.penalty))
	b = binary.BigEndian.AppendUint64(b, uint64(e.penaltyAt))
	for _, s := range []string{e.family, e.ja4, e.ua} {
		s = s[:min(len(s), 0xffff)]
		b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
		b = append(b, s...)
	}
	return b
}

func decodeEntry(b []byte, e *entry) bool {
	if len(b) < 8+2*bucketSize+16 {
		return false
	}
	e.minute = int64(binary.BigEndian.Uint64(b))
	b = b[8:]
	for _, bk := range []*bucket{&e.cur, &e.prev} {
		for _, n := range []*uint32{&bk.requests, &bk.cookies, &bk.referers, &bk.cleared, &bk.returning, &bk.blocked, &bk.cost} {
			*n = binary.BigEndian.Uint32(b)
			b = b[4:]
		}
		b = b[copy(bk.ips[:], b):]
		b = b[copy(bk.uris[:], b):]
	}
	e.penalty = math.Float64frombits(binary.BigEndian.Uint64(b))
	e.penaltyAt = int64(binary.BigEndian.Uint64(b[8:]))
	b = b[16:]
	if math.IsNaN(e.penalty) || math.IsInf(e.penalty, 0) || e.penalty < 0 {
		return false
	}
	for _, s := range []*string{&e.family, &e.ja4, &e.ua} {
		if len(b) < 2 {
			return false
		}
		n := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+n {
			return false
		}
		*s = string(b[2 : 2+min(n, 200)]) // as long as Observe keeps them
		b = b[2+n:]
	}
	return true
}
