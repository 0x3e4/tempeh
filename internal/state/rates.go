package state

import (
	"sync"
	"time"
)

// Rates counts events per key over the last minute, for a bounded number
// of keys: two one-minute buckets, the older one weighted by how much of
// it is still inside the window.
type Rates struct {
	mu   sync.Mutex
	keys map[string]*rate
	max  int
	now  func() time.Time
}

type rate struct {
	minute    int64
	cur, prev int
}

// NewRates tracks up to max keys.
func NewRates(max int) *Rates {
	return &Rates{keys: map[string]*rate{}, max: max, now: time.Now}
}

// Add counts one event for key and returns the count over the last minute,
// this one included.
func (r *Rates) Add(key string) int {
	now := r.now()
	m := now.Unix() / 60
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.keys[key]
	if e == nil {
		if len(r.keys) >= r.max {
			for k, v := range r.keys { // drop idle keys first, else any one
				if v.minute < m-1 {
					delete(r.keys, k)
				}
			}
			if len(r.keys) >= r.max {
				for k := range r.keys {
					delete(r.keys, k)
					break
				}
			}
		}
		e = &rate{minute: m}
		r.keys[key] = e
	}
	switch {
	case e.minute == m-1:
		e.prev, e.cur, e.minute = e.cur, 0, m
	case e.minute < m-1:
		e.prev, e.cur, e.minute = 0, 0, m
	}
	e.cur++
	elapsed := float64(now.Unix()%60) / 60
	return e.cur + int(float64(e.prev)*(1-elapsed))
}
