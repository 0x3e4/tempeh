package stats

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The minute buckets last for the retention. What outlives them is a tally
// per day, on disk and, with cluster.redis, in Redis: it answers window=all
// and holds the total of what was saved.
//
// Every worker sees every decision, so every worker tallies the same day.
// None of them adds up the others': of two copies of a day the one with
// more requests wins, a closed day is read and written once, and a worker
// that joins later finds the days the others left. Restarts are safe because
// a day remembers how far it got: restoring the event log skips what is in it.

// Tally is what happened on a day, overall or on a host.
type Tally struct {
	Requests       uint64 `json:"requests"`
	ResponseBytes  uint64 `json:"response_bytes,omitempty"`
	SavedRequests  uint64 `json:"saved_requests,omitempty"`
	SavedBytes     uint64 `json:"saved_bytes,omitempty"` // estimated
	CacheRequests  uint64 `json:"cache_requests,omitempty"`
	CachedRequests uint64 `json:"cached_requests,omitempty"`
	CachedBytes    uint64 `json:"cached_bytes,omitempty"`
	// The waiting room: let in, turned away, and the seconds those let in
	// from the queue waited.
	RoomLetIn      uint64            `json:"room_let_in,omitempty"`
	RoomTurnedAway uint64            `json:"room_turned_away,omitempty"`
	RoomWaitedSum  uint64            `json:"room_waited_sum,omitempty"`
	RoomWaitedN    uint64            `json:"room_waited_n,omitempty"`
	Actions        map[string]uint64 `json:"actions,omitempty"`
	Categories     map[string]uint64 `json:"categories,omitempty"`
	Statuses       map[string]uint64 `json:"statuses,omitempty"`
	Upstream       *Upstream         `json:"upstream,omitempty"`
	Views          Views             `json:"views,omitzero"`
	Kex            Kex               `json:"kex,omitzero"`
}

func bump(m *map[string]uint64, key string) {
	if *m == nil {
		*m = map[string]uint64{}
	}
	(*m)[key]++
}

func (t *Tally) add(o *Observation) {
	t.Requests++
	t.ResponseBytes += uint64(max(o.ResponseBytes, 0))
	if o.Saved {
		t.SavedRequests++
		t.SavedBytes += uint64(max(o.SavedBytes, 0))
	}
	if o.CacheAsked {
		t.CacheRequests++
	}
	if o.Cached {
		t.CachedRequests++
		t.CachedBytes += uint64(max(o.ResponseBytes, 0))
	}
	switch o.RoomState {
	case "let_in":
		t.RoomLetIn++
		if o.RoomWaited > 0 {
			t.RoomWaitedSum += uint64(o.RoomWaited)
			t.RoomWaitedN++
		}
	case "full", "rejected":
		t.RoomTurnedAway++
	}
	bump(&t.Actions, o.Action)
	if o.Banned {
		bump(&t.Actions, "banned")
	}
	if o.ShadowAction == "block" && o.Action != "block" {
		bump(&t.Actions, "shadow_block")
	}
	bump(&t.Categories, o.Category)
	if o.Status > 0 {
		bump(&t.Statuses, statusClass(o.Status))
	}
	if o.UpstreamMS > 0 || o.UpstreamError != "" {
		if t.Upstream == nil {
			t.Upstream = &Upstream{}
		}
		t.Upstream.add(o)
	}
	t.Views.add(o)
	t.Kex.add(o)
}

// Day is one UTC day. Top keeps the busiest keys of each table; hosts have
// no tables, which would multiply the size of every day by their number.
type Day struct {
	Date    string    `json:"date"` // 2006-01-02
	Through time.Time `json:"through"`
	Tally
	Top   map[string]map[string]uint64 `json:"top,omitempty"`
	Hosts map[string]*Tally            `json:"hosts,omitempty"`
	// Countries counts every country exactly (countCountry), where Top
	// keeps the busiest; a day written before it has only Top's.
	Countries map[string]uint64 `json:"countries,omitempty"`
	// Endpoints are the day's busiest endpoints, of all hosts.
	Endpoints map[string]*endpoint `json:"endpoints,omitempty"`
}

// HistoryStore is where workers on different hosts leave closed days: a
// cluster.Set.
type HistoryStore interface {
	Load() (map[string]string, int64, error)
	Put(pairs ...string) error
	Version() (int64, error)
}

// Lifetime is what tempeh kept from the upstream since it started counting.
type Lifetime struct {
	Since    time.Time `json:"since"`
	Requests uint64    `json:"requests"`
	Bytes    uint64    `json:"bytes"` // estimated
}

// dayTopFactor sizes a day's tables while it is open: a day has more keys
// than a minute, and the busiest are only known at its end.
const dayTopFactor = 4

// history is the Aggregator's days. dayNumber is days since the epoch.
type history struct {
	dir     string
	days    map[int64]*Day
	floors  map[int64]time.Time // restored events up to here are in the day
	files   map[int64]uint64    // the requests of the day's file
	shared  map[int64]uint64    // the requests of the day in the store
	version int64               // of the store, as last read
}

func dayNumber(t time.Time) int64 { return t.Unix() / 86400 }

func dayName(n int64) string { return time.Unix(n*86400, 0).UTC().Format(time.DateOnly) }

// OpenHistory loads the days from dir and the store (nil without one). An
// empty dir keeps them in memory. Days that can't be read are reported and
// left out.
func (a *Aggregator) OpenHistory(dir string, store HistoryStore) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.hist = &history{dir: dir, days: map[int64]*Day{}, floors: map[int64]time.Time{}, files: map[int64]uint64{}, shared: map[int64]uint64{}}
	var errs []error
	if dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
		errs = append(errs, a.readFiles())
	}
	if store != nil {
		errs = append(errs, a.readStore(store))
	}
	return errors.Join(errs...)
}

func (a *Aggregator) adopt(n int64, d *Day) {
	h := a.hist
	if cur := h.days[n]; cur == nil || d.Requests > cur.Requests {
		// Another worker's writing: as many endpoints as an open day
		// keeps, their histograms in bounds.
		d.Endpoints = heldEndpoints(d.Endpoints, a.k*dayTopFactor)
		h.days[n], h.floors[n] = d, d.Through
	}
}

func (a *Aggregator) readFiles() error {
	h := a.hist
	names, err := filepath.Glob(filepath.Join(h.dir, "*.json"))
	if err != nil {
		return err
	}
	today := dayNumber(a.now())
	var errs []error
	for _, p := range names {
		date := strings.TrimSuffix(filepath.Base(p), ".json")
		t, err := time.Parse(time.DateOnly, date)
		if err != nil {
			continue
		}
		n := dayNumber(t)
		if _, known := h.files[n]; known && (n == today || h.days[n] != nil && h.files[n] >= h.days[n].Requests) {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var d Day
		if err := json.Unmarshal(data, &d); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			continue
		}
		h.files[n] = d.Requests
		a.adopt(n, &d)
	}
	return errors.Join(errs...)
}

func (a *Aggregator) readStore(store HistoryStore) error {
	h := a.hist
	v, err := store.Version()
	if err != nil {
		return err
	}
	if v != 0 && v == h.version {
		return nil
	}
	fields, v, err := store.Load()
	if err != nil {
		return err
	}
	h.version = v
	for date, data := range fields {
		var d Day
		t, err := time.Parse(time.DateOnly, date)
		if err != nil || json.Unmarshal([]byte(data), &d) != nil {
			continue
		}
		n := dayNumber(t)
		h.shared[n] = d.Requests
		a.adopt(n, &d)
	}
	return nil
}

// ShareHistory writes the days that changed, reads what other workers left,
// and gives the store the closed days it lacks. A store that is down gets
// them later.
func (a *Aggregator) ShareHistory(store HistoryStore) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.hist
	if h == nil {
		return nil
	}
	var errs []error
	if h.dir != "" {
		errs = append(errs, a.readFiles())
	}
	storeUp := store != nil
	if storeUp {
		if err := a.readStore(store); err != nil {
			errs = append(errs, err)
			storeUp = false
		}
	}
	today := dayNumber(a.now())
	for n, d := range h.days {
		if n < today {
			d.trim(a.k)
		}
		written := h.files[n] >= d.Requests
		sharedDay := n == today || h.shared[n] >= d.Requests
		if written && sharedDay {
			continue
		}
		d.Through = a.now().UTC()
		data, err := json.Marshal(d)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !written && h.dir != "" {
			if err := writeDay(filepath.Join(h.dir, dayName(n)+".json"), data); err != nil {
				errs = append(errs, err)
			} else {
				h.files[n] = d.Requests
			}
		}
		if !sharedDay && storeUp {
			if err := store.Put(d.Date, string(data)); err != nil {
				errs = append(errs, err)
				storeUp = false
			} else {
				h.shared[n] = d.Requests
			}
		}
	}
	return errors.Join(errs...)
}

// writeDay replaces the file in one step, so a crash leaves the last one.
func writeDay(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".day-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// trim keeps the k busiest keys of each table.
func (d *Day) trim(k int) {
	d.Endpoints = trimEndpoints(d.Endpoints, k)
	for dim, m := range d.Top {
		if len(m) <= k {
			continue
		}
		kept := make(map[string]uint64, k)
		for _, kv := range Sorted(m, k) {
			kept[kv.Key] = kv.Count
		}
		d.Top[dim] = kept
	}
}

// tallyDay counts an observation on its day. hosted says the host has
// aggregates of its own. Called with a.mu held.
func (a *Aggregator) tallyDay(o *Observation, path, end string, hosted bool) {
	h := a.hist
	n := dayNumber(o.Time)
	if !o.Time.After(h.floors[n]) {
		return
	}
	d := h.days[n]
	if d == nil {
		d = &Day{Date: dayName(n), Top: map[string]map[string]uint64{}, Hosts: map[string]*Tally{}}
		h.days[n] = d
	}
	if d.Top == nil {
		d.Top = map[string]map[string]uint64{}
	}
	if d.Hosts == nil {
		d.Hosts = map[string]*Tally{}
	}
	d.add(o)
	if d.Countries == nil {
		d.Countries = map[string]uint64{}
	}
	countCountry(d.Countries, o.Country)
	if hosted {
		t := d.Hosts[o.Host]
		if t == nil {
			t = &Tally{}
			d.Hosts[o.Host] = t
		}
		t.add(o)
	}
	if end != "" {
		t := endpoints{m: d.Endpoints, k: a.k * dayTopFactor}
		t.add(end, o)
		d.Endpoints = t.m
	}
	keys(o, path, func(dim, key string, n uint64) {
		t := topK{m: d.Top[dim], k: a.k * dayTopFactor}
		t.addN(key, n)
		if t.m != nil {
			d.Top[dim] = t.m
		}
	})
}

// HistoryEmpty says no day has been kept yet, as after an upgrade: the event
// logs are all there is.
func (a *Aggregator) HistoryEmpty() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.hist == nil || len(a.hist.days) == 0
}

// maxDailyPoints bounds the series of window=all: past it, a point is a week.
const maxDailyPoints = 180

// QueryAll is Query over every day kept, for all hosts or one. ok is false
// when no day knows the host. Days have tables for all hosts only, so a
// host's report has empty ones.
func (a *Aggregator) QueryAll(host string, n int) (rep Report, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hist == nil {
		return Report{}, false
	}
	nums := make([]int64, 0, len(a.hist.days))
	for d := range a.hist.days {
		nums = append(nums, d)
	}
	sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
	today := dayNumber(a.now())
	first := today
	if len(nums) > 0 {
		first = min(nums[0], today)
	}
	stepDays := int64(1)
	if today-first+1 > maxDailyPoints {
		stepDays = 7
	}
	rep = Report{From: time.Unix(first*86400, 0).UTC(), To: a.now().UTC(), Step: (time.Duration(stepDays) * 24 * time.Hour).String(),
		Totals: map[string]uint64{}, Top: map[string][]KV{}}
	cats, statuses, countries := map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
	top := map[string]map[string]uint64{}
	for _, dim := range dims {
		top[dim] = map[string]uint64{}
	}
	var allSum, allN uint64
	var allUp Upstream
	ends := map[string]uint64{}
	for start := first; start <= today; start += stepDays {
		p := Point{Time: time.Unix(start*86400, 0).UTC()}
		var wsum, wn uint64
		var up Upstream
		for n := start; n < start+stepDays && n <= today; n++ {
			d := a.hist.days[n]
			if d == nil {
				continue
			}
			countEndpoints(ends, endpointsOfHost(d.Endpoints, host))
			t := &d.Tally
			if host != "" {
				if t = d.Hosts[host]; t == nil {
					continue
				}
				ok = true
			} else {
				ok = true
				cs := d.Countries
				if len(cs) == 0 {
					cs = d.Top[Countries] // a day from before the exact counts
				}
				for k, v := range cs {
					countries[k] += v
				}
				for dim, m := range d.Top {
					if top[dim] != nil {
						for k, v := range m {
							top[dim][k] += v
						}
					}
				}
			}
			p.Requests += t.Requests
			p.Allow += t.Actions["allow"]
			p.Challenge += t.Actions["challenge"]
			p.Tarpit += t.Actions["tarpit"]
			p.Labyrinth += t.Actions["labyrinth"]
			p.Block += t.Actions["block"]
			p.ShadowBlock += t.Actions["shadow_block"]
			p.ResponseBytes += t.ResponseBytes
			p.SavedRequests += t.SavedRequests
			p.SavedBytes += t.SavedBytes
			p.CacheRequests += t.CacheRequests
			p.CachedRequests += t.CachedRequests
			p.CachedBytes += t.CachedBytes
			p.RoomLetIn += t.RoomLetIn
			p.RoomTurnedAway += t.RoomTurnedAway
			up.merge(t.Upstream)
			p.addViews(t.Views)
			t.Views.total(rep.Totals)
			p.addKex(t.Kex)
			t.Kex.total(rep.Totals)
			wsum, wn = wsum+t.RoomWaitedSum, wn+t.RoomWaitedN
			rep.Totals["room_let_in"] += t.RoomLetIn
			rep.Totals["room_turned_away"] += t.RoomTurnedAway
			for k, v := range t.Actions {
				rep.Totals[k] += v
			}
			rep.Totals["requests"] += t.Requests
			rep.Totals["response_bytes"] += t.ResponseBytes
			rep.Totals["saved_requests"] += t.SavedRequests
			rep.Totals["saved_bytes"] += t.SavedBytes
			rep.Totals["cache_requests"] += t.CacheRequests
			rep.Totals["cached_requests"] += t.CachedRequests
			rep.Totals["cached_bytes"] += t.CachedBytes
			for k, v := range t.Categories {
				cats[k] += v
			}
			for k, v := range t.Statuses {
				statuses[k] += v
				if !statusClasses[k] {
					continue // a day from the store: another worker's writing
				}
				if p.Statuses == nil {
					p.Statuses = map[string]uint64{}
				}
				p.Statuses[k] += v
			}
		}
		if wn > 0 {
			p.RoomWaitSeconds = wsum / wn
		}
		allSum, allN = allSum+wsum, allN+wn
		p.Upstream = up.report()
		allUp.merge(&up)
		rep.Series = append(rep.Series, p)
	}
	rep.Endpoints = endpointRows(ends, n, len(rep.Series), func(add func(int, map[string]*endpoint)) {
		for d, day := range a.hist.days {
			if d >= first && d <= today {
				add(int((d-first)/stepDays), endpointsOfHost(day.Endpoints, host))
			}
		}
	})
	rep.Upstream = allUp.report()
	if allN > 0 {
		rep.Totals["room_wait_seconds"] = allSum / allN
	}
	rep.Categories, rep.Statuses = Sorted(cats, 0), Sorted(statuses, 0)
	rep.Countries = Sorted(countries, 0)
	for _, dim := range dims {
		if whole[dim] {
			rep.Top[dim] = Sorted(top[dim], 0)
		} else {
			rep.Top[dim] = Sorted(top[dim], n)
		}
	}
	return rep, ok || host == ""
}

// HostRequestsAll counts every host's requests over all days.
func (a *Aggregator) HostRequestsAll() map[string]uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]uint64{}
	if a.hist != nil {
		for _, d := range a.hist.days {
			for h, t := range d.Hosts {
				out[h] += t.Requests
			}
		}
	}
	return out
}

// Saved adds up what was kept from the upstream over all days, nil if days
// aren't kept.
func (a *Aggregator) Saved() *Lifetime {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hist == nil {
		return nil
	}
	l := &Lifetime{}
	first := int64(-1)
	for n, d := range a.hist.days {
		l.Requests += d.SavedRequests
		l.Bytes += d.SavedBytes
		if d.SavedRequests > 0 && (first < 0 || n < first) {
			first = n
		}
	}
	if first < 0 {
		first = dayNumber(a.now())
	}
	l.Since = time.Unix(first*86400, 0).UTC()
	return l
}
