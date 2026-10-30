package state

import (
	"encoding/binary"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
)

// Rates counts events per key over the last minute, for a bounded number
// of keys: two one-minute buckets, the older one weighted by how much of
// it is still inside the window.
type Rates struct {
	mu   sync.Mutex
	keys map[string]*rate
	max  int
	now  func() time.Time
	// dirty, with Share: the keys counted since the last Export.
	dirty map[string]bool
}

type rate struct {
	minute    int64
	cur, prev int
	// others is what the other workers counted (cluster.redis).
	others *rate
}

func (e *rate) rotate(m int64) {
	switch {
	case e.minute == m-1:
		e.prev, e.cur, e.minute = e.cur, 0, m
	case e.minute < m-1:
		e.prev, e.cur, e.minute = 0, 0, m
	}
}

// NewRates tracks up to max keys.
func NewRates(max int) *Rates {
	return &Rates{keys: map[string]*rate{}, max: max, now: time.Now}
}

// Share starts recording what changed, for Export.
func (r *Rates) Share() {
	r.mu.Lock()
	r.dirty = map[string]bool{}
	r.mu.Unlock()
}

// Add counts one event for key and returns the count over the last minute,
// this one included.
func (r *Rates) Add(key string) int {
	now := r.now()
	m := now.Unix() / 60
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.entry(key, m)
	e.rotate(m)
	e.cur++
	if r.dirty != nil {
		r.dirty[key] = true
	}
	cur, prev := e.cur, e.prev
	if o := e.others; o != nil {
		ob := *o
		ob.rotate(m)
		cur, prev = cur+ob.cur, prev+ob.prev
	}
	elapsed := float64(now.Unix()%60) / 60
	return cur + int(float64(prev)*(1-elapsed))
}

// entry returns key's counts, making room for them if new. Caller holds mu.
func (r *Rates) entry(key string, m int64) *rate {
	e := r.keys[key]
	if e != nil {
		return e
	}
	if len(r.keys) >= r.max {
		for k, v := range r.keys { // drop idle keys first, else any one
			if v.minute < m-1 {
				delete(r.keys, k)
				delete(r.dirty, k)
			}
		}
		if len(r.keys) >= r.max {
			for k := range r.keys {
				delete(r.keys, k)
				delete(r.dirty, k)
				break
			}
		}
	}
	e = &rate{minute: m}
	r.keys[key] = e
	return e
}

// Export implements cluster.Table.
func (r *Rates) Export(now time.Time) []cluster.Entry {
	m := now.Unix() / 60
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]cluster.Entry, 0, len(r.dirty))
	for k := range r.dirty {
		if e := r.keys[k]; e != nil {
			e.rotate(m)
			v := binary.BigEndian.AppendUint64(nil, uint64(e.minute))
			v = binary.BigEndian.AppendUint32(v, uint32(e.cur))
			v = binary.BigEndian.AppendUint32(v, uint32(e.prev))
			out = append(out, cluster.Entry{Key: k, Value: v, Until: now.Add(2 * time.Minute)})
		}
	}
	clear(r.dirty)
	return out
}

// Import implements cluster.Table.
func (r *Rates) Import(key string, vals [][]byte, _ int64, now time.Time) {
	m := now.Unix() / 60
	o := &rate{minute: m}
	for _, v := range vals {
		if len(v) != 16 {
			continue
		}
		w := rate{minute: int64(binary.BigEndian.Uint64(v)), cur: int(binary.BigEndian.Uint32(v[8:])), prev: int(binary.BigEndian.Uint32(v[12:]))}
		w.rotate(m)
		o.cur += w.cur
		o.prev += w.prev
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.keys[key]; e != nil {
		e.others = o
	}
}
