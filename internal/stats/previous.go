package stats

import "time"

// Previous sums up the window before a report's window, as long as it: what
// the report's figures compare with. It has the totals, the status classes
// and what the upstream did, not the tables.
type Previous struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Partial: counting began after From (a start, or a host's stats
	// begun later), so the window is not all there and is no measure.
	Partial  bool              `json:"partial,omitempty"`
	Totals   map[string]uint64 `json:"totals"`
	Statuses map[string]uint64 `json:"statuses,omitempty"`
	Upstream *UpstreamReport   `json:"upstream,omitempty"`
}

// at is minute's bucket, from the minutes or those kept before them; nil
// if neither holds it. The caller holds a.mu.
func (a *Aggregator) at(minute int64) *bucket {
	i := minute % int64(len(a.buckets))
	if b := &a.buckets[i]; b.minute == minute {
		return b
	}
	if a.older != nil {
		if b := &a.older[i]; b.minute == minute {
			return b
		}
	}
	return nil
}

// Previous sums up the window before the last one (Query's), as long; nil
// for a window longer than the retention, as the minutes before the
// last ones are kept for one retention more.
func (a *Aggregator) Previous(window time.Duration) *Previous {
	first, _ := a.span(window)
	w := int64(max(window, time.Minute) / time.Minute)
	if w > int64(len(a.buckets)) {
		return nil
	}
	from, to := first-w, first-1
	p := &Previous{From: time.Unix(from*60, 0).UTC(), To: time.Unix(first*60, 0).UTC(), Totals: map[string]uint64{}}
	var up Upstream
	a.mu.Lock()
	p.Partial = a.known == 0 || from < a.known
	for m := from; m <= to; m++ {
		b := a.at(m)
		if b == nil {
			continue
		}
		b.total(p.Totals)
		for k, v := range b.statuses {
			if !statusClasses[k] {
				continue
			}
			if p.Statuses == nil {
				p.Statuses = map[string]uint64{}
			}
			p.Statuses[k] += v
		}
		up.merge(b.up)
	}
	a.mu.Unlock()
	p.Upstream = up.report()
	return p
}

// PreviousHost is Previous for one host; nil when it has no aggregates of
// its own.
func (a *Aggregator) PreviousHost(host string, window time.Duration) *Previous {
	a.hostsMu.Lock()
	s := a.hosts[Host(host)]
	a.hostsMu.Unlock()
	if s == nil {
		return nil
	}
	return s.agg.Previous(window)
}
