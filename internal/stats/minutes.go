package stats

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
)

// The minutes of the retention period, kept in Redis so a worker that is
// replaced (a rollout) finds them: the shared stream of decisions it
// replays holds only so many, fewer than a busy day has. Every worker
// counts every worker's decisions, so the workers' minutes are the same and
// any of them may write one.

// minuteJSON is a bucket as it is kept.
type minuteJSON struct {
	Minute      int64                        `json:"m"`
	Requests    uint64                       `json:"r,omitempty"`
	Response    uint64                       `json:"rb,omitempty"`
	Saved       uint64                       `json:"s,omitempty"`
	SavedBytes  uint64                       `json:"sb,omitempty"`
	CacheAsked  uint64                       `json:"ca,omitempty"`
	Cached      uint64                       `json:"ch,omitempty"`
	CachedBytes uint64                       `json:"cb,omitempty"`
	Actions     map[string]uint64            `json:"a,omitempty"`
	Categories  map[string]uint64            `json:"c,omitempty"`
	Statuses    map[string]uint64            `json:"st,omitempty"`
	Countries   map[string]uint64            `json:"co,omitempty"`
	Top         map[string]map[string]uint64 `json:"t,omitempty"`
}

// keptMinute is one minute of every host and of each host with
// aggregates of its own.
type keptMinute struct {
	All   minuteJSON            `json:"all"`
	Hosts map[string]minuteJSON `json:"hosts,omitempty"`
}

func (b *bucket) kept() minuteJSON {
	m := minuteJSON{Minute: b.minute, Requests: b.requests, Response: b.response, Saved: b.saved, SavedBytes: b.savedBytes,
		CacheAsked: b.cacheAsked, Cached: b.cached, CachedBytes: b.cachedBytes,
		Actions: b.actions, Categories: b.categories, Statuses: b.statuses, Countries: b.countries}
	if len(b.top) > 0 {
		m.Top = make(map[string]map[string]uint64, len(b.top))
		for d, t := range b.top {
			if len(t.m) > 0 {
				m.Top[d] = t.m
			}
		}
	}
	return m
}

func (m minuteJSON) bucket(k int) bucket {
	b := bucket{minute: m.Minute, requests: m.Requests, response: m.Response, saved: m.Saved, savedBytes: m.SavedBytes,
		cacheAsked: m.CacheAsked, cached: m.Cached, cachedBytes: m.CachedBytes,
		actions: nonNil(m.Actions), categories: nonNil(m.Categories), statuses: nonNil(m.Statuses), countries: nonNil(m.Countries),
		top: map[string]*topK{}}
	for _, d := range dims {
		t := &topK{k: k}
		if src := m.Top[d]; len(src) > 0 {
			t.m = make(map[string]uint64, len(src))
			for key, n := range src {
				if len(t.m) >= k {
					break // kept with a larger top_k: as many as this one tracks
				}
				t.m[key] = n
			}
		}
		b.top[d] = t
	}
	return b
}

func nonNil(m map[string]uint64) map[string]uint64 {
	if m == nil {
		return map[string]uint64{}
	}
	return m
}

// Minute is minute (minutes since the epoch) as kept: compressed, with the
// hosts that had requests in it. ok is false for a minute with none, or
// one the aggregates no longer hold.
func (a *Aggregator) Minute(minute int64) (data string, ok bool) {
	a.mu.Lock()
	b := &a.buckets[minute%int64(len(a.buckets))]
	if b.minute != minute || b.requests == 0 {
		a.mu.Unlock()
		return "", false
	}
	km := keptMinute{All: b.kept()}
	a.mu.Unlock()
	a.hostsMu.Lock()
	slots := make(map[string]*hostSlot, len(a.hosts))
	for h, s := range a.hosts {
		slots[h] = s
	}
	a.hostsMu.Unlock()
	for h, s := range slots {
		s.agg.mu.Lock()
		if hb := &s.agg.buckets[minute%int64(len(s.agg.buckets))]; hb.minute == minute && hb.requests > 0 {
			if km.Hosts == nil {
				km.Hosts = map[string]minuteJSON{}
			}
			km.Hosts[h] = hb.kept()
		}
		s.agg.mu.Unlock()
	}
	raw, err := json.Marshal(km)
	if err != nil {
		return "", false
	}
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write(raw)
	if w.Close() != nil {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(z.Bytes()), true
}

// maxKeptMinute bounds what a kept minute may inflate to: the store is
// another worker's writing, read at start.
const maxKeptMinute = 8 << 20

// RestoreMinute puts a kept minute back, for every host and those with
// aggregates of their own, and seals it: until Unseal, the decisions of a
// sealed minute replayed from the event log count for the days only, as
// the minute has them already. A minute outside the retention period, or
// one already holding requests, is left alone.
func (a *Aggregator) RestoreMinute(data string) error {
	z, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return err
	}
	r, err := gzip.NewReader(bytes.NewReader(z))
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxKeptMinute+1))
	if err != nil {
		return err
	}
	if len(raw) > maxKeptMinute {
		return errors.New("a kept minute too large")
	}
	var km keptMinute
	if err := json.Unmarshal(raw, &km); err != nil {
		return err
	}
	minute := km.All.Minute
	last := a.now().Unix() / 60
	if minute <= last-int64(len(a.buckets)) || minute > last {
		return nil // outside the retention period
	}
	a.mu.Lock()
	b := &a.buckets[minute%int64(len(a.buckets))]
	if b.minute == minute && b.requests > 0 {
		a.mu.Unlock()
		return nil // counted here already
	}
	*b = km.All.bucket(a.k)
	if a.sealed == nil {
		a.sealed = map[int64]bool{}
	}
	a.sealed[minute] = true
	a.mu.Unlock()
	for h, hm := range km.Hosts {
		if h = Host(h); h == "" {
			continue
		}
		s := a.slot(h, minute)
		if s == nil {
			continue // no slot for it (pinned hosts, or none free)
		}
		s.agg.mu.Lock()
		*(&s.agg.buckets[minute%int64(len(s.agg.buckets))]) = hm.bucket(s.agg.k)
		s.agg.mu.Unlock()
	}
	return nil
}

// Unseal ends the restore: from now on every decision counts in its
// minute, a late one from another worker included.
func (a *Aggregator) Unseal() {
	a.mu.Lock()
	a.sealed = nil
	a.mu.Unlock()
}
