package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
)

// RuleHits keeps how often each rule matched, every worker together and
// across restarts and rollouts: in a shared store (cluster.redis, the
// rule_hits hash), else in a file next to the bans, else in this process
// only. The engine counts a worker's hits since it started; Flush adds
// what it counted since the last flush, so a worker that restarts and
// counts from zero again adds only what is new.
type RuleHits struct {
	mu      sync.Mutex
	file    string
	store   Store
	pending bool              // a store is coming (cluster.redis has not answered)
	flushed map[string]uint64 // the engine's count at the last flush, by rule id
	totals  map[string]uint64 // every worker's hits as last read or written, by rule id
}

// NewRuleHits reads file ("" for none) for the hits kept so far.
func NewRuleHits(file string) (*RuleHits, error) {
	h := &RuleHits{file: file, flushed: map[string]uint64{}, totals: map[string]uint64{}}
	if file == "" {
		return h, nil
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &h.totals); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return h, nil
}

// Pend marks the hits as waiting for their store: until Share, a flush
// keeps what it would write.
func (h *RuleHits) Pend() {
	h.mu.Lock()
	h.pending = h.store == nil
	h.mu.Unlock()
}

// Share keeps the hits in st from now on. A store never written takes the
// hits of this worker's file, so moving to Redis keeps them.
func (h *RuleHits) Share(st Store) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	ver, err := st.Version()
	if err != nil {
		return err
	}
	if ver == 0 {
		for id, n := range h.totals {
			if err := st.IncrBy(id, int64(n)); err != nil {
				return err
			}
		}
	}
	h.store, h.pending = st, false
	return h.readLocked()
}

// readLocked takes the totals from the store.
func (h *RuleHits) readLocked() error {
	fields, _, err := h.store.Load()
	if err != nil {
		return err
	}
	totals := make(map[string]uint64, len(fields))
	for id, v := range fields {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			totals[id] = n
		}
	}
	h.totals = totals
	return nil
}

// Flush adds the hits the engine counted since the last flush (now: its
// counts since this process started, by rule id) to the store or the file,
// and reads every worker's totals back.
func (h *RuleHits) Flush(now map[string]uint64) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending {
		return nil // nothing is lost: the engine still counts, the next flush adds it
	}
	var err error
	for id, n := range now {
		was := h.flushed[id]
		if n < was {
			was = 0 // a rule removed and added again counts from zero
		}
		if n == was {
			continue
		}
		d := n - was
		if h.store != nil {
			if e := h.store.IncrBy(id, int64(d)); e != nil {
				err = e
				continue // not flushed: the next flush adds it
			}
		}
		h.flushed[id] = n
		h.totals[id] += d
	}
	switch {
	case h.store != nil:
		if e := h.readLocked(); e != nil && err == nil {
			err = e
		}
	case h.file != "":
		data, e := json.Marshal(h.totals)
		if e == nil {
			e = WriteFileAtomic(h.file, data, 0o600)
		}
		if e != nil && err == nil {
			err = e
		}
	}
	if err != nil {
		return fmt.Errorf("rule hits: %w", err)
	}
	return nil
}

// Total is a rule's hits, every worker's together: the kept total and what
// this worker counted since its last flush (now: the engine's count).
func (h *RuleHits) Total(id string, now uint64) uint64 {
	if h == nil {
		return now
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	was := h.flushed[id]
	if now < was {
		was = 0
	}
	return h.totals[id] + now - was
}

// Forget drops a rule's hits, as it is deleted: a rule added later under
// its id starts from zero.
func (h *RuleHits) Forget(id string) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.totals, id)
	if h.store != nil {
		return h.store.Delete(id)
	}
	if h.file != "" {
		data, err := json.Marshal(h.totals)
		if err != nil {
			return err
		}
		return WriteFileAtomic(h.file, data, 0o600)
	}
	return nil
}
