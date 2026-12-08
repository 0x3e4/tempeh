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
	Minute         int64                        `json:"m"`
	Requests       uint64                       `json:"r,omitempty"`
	Response       uint64                       `json:"rb,omitempty"`
	Saved          uint64                       `json:"s,omitempty"`
	SavedBytes     uint64                       `json:"sb,omitempty"`
	CacheAsked     uint64                       `json:"ca,omitempty"`
	Cached         uint64                       `json:"ch,omitempty"`
	CachedBytes    uint64                       `json:"cb,omitempty"`
	RoomLetIn      uint64                       `json:"rl,omitempty"`
	RoomTurnedAway uint64                       `json:"rt,omitempty"`
	RoomWaitedSum  uint64                       `json:"rws,omitempty"`
	RoomWaitedN    uint64                       `json:"rwn,omitempty"`
	RoomWaiting    uint64                       `json:"rw,omitempty"`
	Actions        map[string]uint64            `json:"a,omitempty"`
	Categories     map[string]uint64            `json:"c,omitempty"`
	Statuses       map[string]uint64            `json:"st,omitempty"`
	Countries      map[string]uint64            `json:"co,omitempty"`
	Top            map[string]map[string]uint64 `json:"t,omitempty"`
	Up             *Upstream                    `json:"up,omitempty"`
	Views          Views                        `json:"v,omitzero"`
	Endpoints      map[string]*endpoint         `json:"e,omitempty"`
	Kex            Kex                          `json:"k,omitzero"`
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
		RoomLetIn: b.roomLetIn, RoomTurnedAway: b.roomTurnedAway, RoomWaitedSum: b.roomWaitedSum, RoomWaitedN: b.roomWaitedN, RoomWaiting: b.roomWaiting,
		Actions: b.actions, Categories: b.categories, Statuses: b.statuses, Countries: b.countries, Up: b.up, Views: b.views, Endpoints: b.ends.m, Kex: b.kex}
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
		roomLetIn: m.RoomLetIn, roomTurnedAway: m.RoomTurnedAway, roomWaitedSum: m.RoomWaitedSum, roomWaitedN: m.RoomWaitedN, roomWaiting: m.RoomWaiting,
		actions: held(m.Actions, maxKinds), categories: held(m.Categories, maxKinds), statuses: classes(m.Statuses), countries: nonNil(m.Countries),
		views: m.Views, kex: m.Kex, top: map[string]*topK{}, ends: endpoints{m: heldEndpoints(m.Endpoints, k), k: k}}
	if m.Up != nil {
		b.up = &Upstream{}
		b.up.merge(m.Up) // held to the histogram's buckets and the kinds of failure
	}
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

// maxKinds bounds the actions and categories of a minute from the store:
// tempeh has a handful of each, and the minute is another worker's
// writing, kept for two retention periods (older).
const maxKinds = 32

// held is m with at most n keys, never nil.
func held(m map[string]uint64, n int) map[string]uint64 {
	if len(m) <= n {
		return nonNil(m)
	}
	out := make(map[string]uint64, n)
	for k, v := range m {
		if len(out) == n {
			break
		}
		out[k] = v
	}
	return out
}

// classes is m with the status classes alone (1xx to 5xx), never nil.
func classes(m map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, 5)
	for k, v := range m {
		if statusClasses[k] {
			out[k] = v
		}
	}
	return out
}

var statusClasses = map[string]bool{"1xx": true, "2xx": true, "3xx": true, "4xx": true, "5xx": true}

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
	if b.minute != minute || b.requests == 0 && b.roomWaiting == 0 {
		a.mu.Unlock()
		return "", false
	}
	// Marshalled under the lock: the minute shares its maps, and a late
	// decision from another worker can still count in it.
	all, err := json.Marshal(b.kept())
	a.mu.Unlock()
	if err != nil {
		return "", false
	}
	km := struct {
		All   json.RawMessage            `json:"all"`
		Hosts map[string]json.RawMessage `json:"hosts,omitempty"`
	}{All: all}
	a.hostsMu.Lock()
	slots := make(map[string]*hostSlot, len(a.hosts))
	for h, s := range a.hosts {
		slots[h] = s
	}
	a.hostsMu.Unlock()
	for h, s := range slots {
		s.agg.mu.Lock()
		if hb := &s.agg.buckets[minute%int64(len(s.agg.buckets))]; hb.minute == minute && (hb.requests > 0 || hb.roomWaiting > 0) {
			if raw, err := json.Marshal(hb.kept()); err == nil {
				if km.Hosts == nil {
					km.Hosts = map[string]json.RawMessage{}
				}
				km.Hosts[h] = raw
			}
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
	a.retire(minute%int64(len(a.buckets)), minute)
	*b = km.All.bucket(a.k)
	a.knows(minute)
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
		i := minute % int64(len(s.agg.buckets))
		if s.agg.buckets[i].minute != minute || s.agg.buckets[i].requests == 0 {
			s.agg.retire(i, minute)
			s.agg.buckets[i] = hm.bucket(s.agg.k)
			s.agg.knows(minute)
		}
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

// MaxWaiting is the kept minute own with, for every host and each host,
// the most waiting at once that it or kept (the same minute as another
// worker kept it) says: each worker reads the queues of the hosts it
// serves only, so the minute kept is the most any of them saw.
func MaxWaiting(own, kept string) string {
	a, err1 := decodeMinute(own)
	b, err2 := decodeMinute(kept)
	if err1 != nil || err2 != nil || a.All.Minute != b.All.Minute {
		return own
	}
	a.All.RoomWaiting = max(a.All.RoomWaiting, b.All.RoomWaiting)
	for h, kb := range b.Hosts {
		ab, ok := a.Hosts[h]
		if !ok {
			if kb.RoomWaiting == 0 {
				continue
			}
			ab = minuteJSON{Minute: kb.Minute}
			if a.Hosts == nil {
				a.Hosts = map[string]minuteJSON{}
			}
		}
		ab.RoomWaiting = max(ab.RoomWaiting, kb.RoomWaiting)
		a.Hosts[h] = ab
	}
	if out, err := encodeMinute(a); err == nil {
		return out
	}
	return own
}

func encodeMinute(km keptMinute) (string, error) {
	raw, err := json.Marshal(km)
	if err != nil {
		return "", err
	}
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write(raw)
	if err := w.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(z.Bytes()), nil
}

func decodeMinute(data string) (keptMinute, error) {
	var km keptMinute
	z, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return km, err
	}
	r, err := gzip.NewReader(bytes.NewReader(z))
	if err != nil {
		return km, err
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxKeptMinute+1))
	if err != nil {
		return km, err
	}
	if len(raw) > maxKeptMinute {
		return km, errors.New("a kept minute too large")
	}
	err = json.Unmarshal(raw, &km)
	return km, err
}
