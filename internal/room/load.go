package room

import (
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Load measures how a host's upstream copes, on this worker: the requests
// at it now, and over the last loadWindow how long it took to answer (the
// time to the first byte) and how many it failed (502, 503, 504, none at
// all). The waiting room opens by itself on it (Auto).
type Load struct {
	mu    sync.Mutex
	hosts map[string]*hostLoad
}

const (
	loadBucket  = 10 * time.Second
	loadBuckets = 3 // loadWindow = 30s
	maxLoadHost = 1000
)

// Edges of the latency histogram; the median is read as the upper edge of
// the bin it falls in.
var latencyEdges = []time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond,
	400 * time.Millisecond, 800 * time.Millisecond, 1600 * time.Millisecond, 3200 * time.Millisecond, 6400 * time.Millisecond,
	12800 * time.Millisecond, 25600 * time.Millisecond}

type bucket struct {
	slot   int64 // the window it counts: unix time / loadBucket
	n      int
	failed int
	bins   [12]int // latencyEdges, and one past the last
}

type hostLoad struct {
	inflight atomic.Int64
	mu       sync.Mutex
	buckets  [loadBuckets]bucket
	seen     time.Time
}

// NewLoad makes an empty measure.
func NewLoad() *Load { return &Load{hosts: map[string]*hostLoad{}} }

func (l *Load) host(h string, now time.Time) *hostLoad {
	l.mu.Lock()
	defer l.mu.Unlock()
	hl := l.hosts[h]
	if hl == nil {
		if len(l.hosts) >= maxLoadHost {
			for k, v := range l.hosts {
				if now.Sub(v.seen) > time.Minute && v.inflight.Load() == 0 {
					delete(l.hosts, k)
				}
			}
			if len(l.hosts) >= maxLoadHost {
				return nil
			}
		}
		hl = &hostLoad{}
		l.hosts[h] = hl
	}
	hl.seen = now
	return hl
}

// Begin counts a request at host's upstream until done is called with how
// long it took to the first byte (0 for none, below 0 for an answer the upstream was
// not asked for: not counted) and whether the upstream failed it.
func (l *Load) Begin(host string, now time.Time) (done func(ttfb time.Duration, failed bool, at time.Time)) {
	if l == nil {
		return func(time.Duration, bool, time.Time) {}
	}
	hl := l.host(host, now)
	if hl == nil {
		return func(time.Duration, bool, time.Time) {}
	}
	hl.inflight.Add(1)
	var once sync.Once
	return func(ttfb time.Duration, failed bool, at time.Time) {
		once.Do(func() {
			hl.inflight.Add(-1)
			hl.add(ttfb, failed, at)
		})
	}
}

func (hl *hostLoad) add(ttfb time.Duration, failed bool, at time.Time) {
	if ttfb < 0 {
		return // answered without the upstream (the cache): not its load
	}
	slot := at.Unix() / int64(loadBucket/time.Second)
	hl.mu.Lock()
	defer hl.mu.Unlock()
	b := &hl.buckets[slot%loadBuckets]
	if b.slot != slot {
		*b = bucket{slot: slot}
	}
	b.n++
	if failed {
		b.failed++
		return
	}
	if ttfb > 0 {
		i := 0
		for i < len(latencyEdges) && ttfb > latencyEdges[i] {
			i++
		}
		b.bins[i]++
	}
}

// Measure is a host's load as Load measured it.
type Measure struct {
	InFlight int64         // requests at its upstream now
	Answers  int           // over the window
	Failed   int           // of them, failed by the upstream
	Median   time.Duration // the median time to the first byte, as a bin's upper edge; 0 without answers
}

// Measures are the hosts' loads, for those measured lately.
func (l *Load) Measures(now time.Time) map[string]Measure {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	hosts := make(map[string]*hostLoad, len(l.hosts))
	for h, hl := range l.hosts {
		if now.Sub(hl.seen) <= loadBucket*loadBuckets || hl.inflight.Load() > 0 {
			hosts[h] = hl
		}
	}
	l.mu.Unlock()
	out := make(map[string]Measure, len(hosts))
	slot := now.Unix() / int64(loadBucket/time.Second)
	for h, hl := range hosts {
		m := Measure{InFlight: hl.inflight.Load()}
		var bins [12]int
		timed := 0
		hl.mu.Lock()
		for _, b := range hl.buckets {
			if slot-b.slot >= loadBuckets || b.slot > slot {
				continue
			}
			m.Answers += b.n
			m.Failed += b.failed
			for i, c := range b.bins {
				bins[i] += c
				timed += c
			}
		}
		hl.mu.Unlock()
		if timed > 0 {
			half, sum := (timed+1)/2, 0
			for i, c := range bins {
				if sum += c; sum >= half {
					if i < len(latencyEdges) {
						m.Median = latencyEdges[i]
					} else {
						m.Median = 2 * latencyEdges[len(latencyEdges)-1]
					}
					break
				}
			}
		}
		out[h] = m
	}
	return out
}

// Auto says when the waiting room opens by itself: any threshold that is
// set and crossed. 0 leaves a threshold out.
type Auto struct {
	InFlight int           `yaml:"in_flight" json:"in_flight"` // requests at the host's upstream at once, on this worker
	Latency  time.Duration `yaml:"latency" json:"latency"`     // the median time to the first byte over the last 30s
	Errors   int           `yaml:"errors" json:"errors"`       // percent of the answers over the last 30s the upstream failed
	For      time.Duration `yaml:"for" json:"for"`             // it stays open this long after the last overload
}

// MinAnswers are the answers a window needs before its median or its
// errors open the room: a few slow answers of a quiet host are no load.
const MinAnswers = 20

// On reports whether any threshold is set.
func (a Auto) On() bool { return a.InFlight > 0 || a.Latency > 0 || a.Errors > 0 }

// Over says why m is an overload ("" if it is not).
func (a Auto) Over(m Measure) string {
	switch {
	case a.InFlight > 0 && m.InFlight >= int64(a.InFlight):
		return "requests at the upstream at once: " + strconv.FormatInt(m.InFlight, 10)
	case a.Latency > 0 && m.Answers-m.Failed >= MinAnswers && m.Median >= a.Latency:
		return "the median time to the first byte: " + m.Median.String()
	case a.Errors > 0 && m.Answers >= MinAnswers && m.Failed*100 >= a.Errors*m.Answers:
		return "upstream errors: " + strconv.Itoa(m.Failed*100/m.Answers) + "%"
	}
	return ""
}
