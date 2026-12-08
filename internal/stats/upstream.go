package stats

import (
	"math"
	"sort"
)

// What the upstream took to answer, and the requests it gave no answer:
// counted per minute and per day like the rest, and merged from the
// minutes of every worker, so the percentiles come from a histogram, not
// from a sample.

// The latency histogram: bucket i holds the answers of at most
// latencyBounds[i] milliseconds (and more than the bucket before), the
// bounds 1 ms and up by a fifth each; the last holds the rest. A
// percentile read from it is within a tenth of the true one.
const (
	latencyBuckets = 70
	latencyGrowth  = 1.2
)

var latencyBounds = func() (b [latencyBuckets]float64) {
	x := 1.0
	for i := range b {
		b[i] = x
		x *= latencyGrowth
	}
	return b
}()

// UpstreamStatusCodes are the status codes of the answers the upstream
// gave, where StatusCodes has every answer's, tempeh's own among them.
const UpstreamStatusCodes = "upstream_status_codes"

// Upstream is what the upstream took to answer and what it failed, of a
// minute or a day. Answers is the sum of Latency.
type Upstream struct {
	Latency []uint64 `json:"lat,omitempty"` // answers by bucket of latencyBounds
	TimeUS  uint64   `json:"us,omitempty"`  // the time of the answers, summed, in µs
	// Opened counts the answers on a connection opened for them, ConnectUS
	// the time those connections took (the name looked up and connected),
	// TLSUS the time of their TLS handshakes and TLSN how many had one.
	Opened    uint64 `json:"opened,omitempty"`
	ConnectUS uint64 `json:"connect_us,omitempty"`
	TLSUS     uint64 `json:"tls_us,omitempty"`
	TLSN      uint64 `json:"tls_n,omitempty"`
	// C4 and C5 count its answers of class 4xx and 5xx, by the status it
	// sent (upstreamStatus), not the one tempeh may have put in its place.
	C4 uint64 `json:"c4,omitempty"`
	C5 uint64 `json:"c5,omitempty"`
	// Failed counts the requests it gave no answer, by why: connect,
	// timeout, tls, closed, no_server, other.
	Failed map[string]uint64 `json:"failed,omitempty"`
}

// maxFailures bounds the kinds of failure counted: the edge names a
// handful (UpstreamError), and a minute from the store is held to it.
const maxFailures = 16

// upstreamStatus is the status the upstream answered o with: the client's
// for an event from a worker that did not keep it.
func upstreamStatus(o *Observation) int {
	if o.UpstreamStatus >= 100 && o.UpstreamStatus <= 599 {
		return o.UpstreamStatus
	}
	return o.Status
}

func latencyBucket(ms float64) int {
	return min(sort.SearchFloat64s(latencyBounds[:], ms), latencyBuckets-1)
}

// maxUpstreamMS bounds one time summed (about 2.8 hours): a decision from
// the log is another worker's writing, and a sum of such made-up times
// would wrap.
const maxUpstreamMS = 1e7

func us(ms float64) uint64 {
	if ms <= 0 || math.IsNaN(ms) {
		return 0
	}
	return uint64(math.Min(ms, maxUpstreamMS) * 1000)
}

// add counts what the upstream did for an observation; it reports whether
// there was anything to count.
func (u *Upstream) add(o *Observation) bool {
	switch {
	case o.UpstreamMS > 0:
		i := latencyBucket(o.UpstreamMS)
		if len(u.Latency) <= i {
			u.Latency = append(u.Latency, make([]uint64, i+1-len(u.Latency))...)
		}
		u.Latency[i]++
		u.TimeUS += us(o.UpstreamMS)
		switch s := upstreamStatus(o); {
		case s >= 400 && s <= 499:
			u.C4++
		case s >= 500 && s <= 599:
			u.C5++
		}
		if o.UpstreamOpened {
			u.Opened++
			u.ConnectUS += us(o.UpstreamConnectMS)
			if o.UpstreamTLSMS > 0 {
				u.TLSUS += us(o.UpstreamTLSMS)
				u.TLSN++
			}
		}
		return true
	case o.UpstreamError != "":
		if u.Failed == nil {
			u.Failed = map[string]uint64{}
		}
		if _, ok := u.Failed[o.UpstreamError]; ok || len(u.Failed) < maxFailures {
			u.Failed[o.UpstreamError]++
		}
		return true
	}
	return false
}

// merge adds o to u; o may be nil.
func (u *Upstream) merge(o *Upstream) {
	if o == nil {
		return
	}
	n := min(len(o.Latency), latencyBuckets) // one from the store holds no more
	if len(u.Latency) < n {
		u.Latency = append(u.Latency, make([]uint64, n-len(u.Latency))...)
	}
	for i, c := range o.Latency[:n] {
		u.Latency[i] += c
	}
	u.TimeUS += o.TimeUS
	u.Opened += o.Opened
	u.ConnectUS += o.ConnectUS
	u.TLSUS += o.TLSUS
	u.TLSN += o.TLSN
	u.C4 += o.C4
	u.C5 += o.C5
	for k, v := range o.Failed {
		if u.Failed == nil {
			u.Failed = map[string]uint64{}
		}
		if _, ok := u.Failed[k]; ok || len(u.Failed) < maxFailures {
			u.Failed[k] += v
		}
	}
}

func (u *Upstream) answers() (n uint64) {
	for _, c := range u.Latency {
		n += c
	}
	return n
}

// quantile is the time in ms under which q of the answers came, read from
// the histogram: interpolated in its bucket on a log scale (linearly in
// the first), the floor of the last for those past it; 0 without answers.
func (u *Upstream) quantile(q float64) float64 {
	total := u.answers()
	if total == 0 {
		return 0
	}
	rank := q * float64(total)
	var seen uint64
	for i, c := range u.Latency {
		if c == 0 {
			continue
		}
		if float64(seen+c) >= rank {
			frac := (rank - float64(seen)) / float64(c)
			switch i {
			case 0:
				return latencyBounds[0] * frac
			case latencyBuckets - 1:
				return latencyBounds[i-1]
			}
			lo, hi := latencyBounds[i-1], latencyBounds[i]
			return lo * math.Pow(hi/lo, frac)
		}
		seen += c
	}
	return latencyBounds[latencyBuckets-2]
}

// UpstreamReport is what the upstream did in a report's window, or one
// step of it.
type UpstreamReport struct {
	Answers uint64 `json:"answers"`
	// Failed: the requests it gave no answer, all of them and by why.
	Failed   uint64            `json:"failed"`
	FailedBy map[string]uint64 `json:"failed_by,omitempty"`
	// The time under which half the answers came, 95 and 99 in 100, in ms.
	P50 float64 `json:"p50_ms"`
	P95 float64 `json:"p95_ms"`
	P99 float64 `json:"p99_ms"`
	// The mean time of an answer, of the connections opened for them and
	// their TLS handshakes, and the wait for the answer beyond those; in ms.
	MeanMS    float64 `json:"mean_ms"`
	ConnectMS float64 `json:"connect_ms"`
	TLSMS     float64 `json:"tls_ms"`
	WaitMS    float64 `json:"wait_ms"`
	Opened    uint64  `json:"opened"` // answers on a connection opened for them
	// The answers of class 4xx and 5xx, the upstream's own.
	Status4xx uint64 `json:"status_4xx"`
	Status5xx uint64 `json:"status_5xx"`
}

func round1(x float64) float64 { return math.Round(x*10) / 10 }

// report sums up u; nil when there is nothing in it.
func (u *Upstream) report() *UpstreamReport {
	n := u.answers()
	var failed uint64
	for _, v := range u.Failed {
		failed += v
	}
	if n == 0 && failed == 0 {
		return nil
	}
	r := &UpstreamReport{Answers: n, Failed: failed, Opened: u.Opened, Status4xx: u.C4, Status5xx: u.C5}
	if len(u.Failed) > 0 {
		r.FailedBy = make(map[string]uint64, len(u.Failed))
		for k, v := range u.Failed {
			r.FailedBy[k] = v
		}
	}
	if n > 0 {
		r.P50, r.P95, r.P99 = round1(u.quantile(0.50)), round1(u.quantile(0.95)), round1(u.quantile(0.99))
		mean := float64(u.TimeUS) / float64(n) / 1000
		r.MeanMS = round1(mean)
		// The wait is what an answer took beyond its share of the
		// connections and handshakes, spread over every answer.
		conn := float64(u.ConnectUS) / float64(n) / 1000
		tls := float64(u.TLSUS) / float64(n) / 1000
		if u.Opened > 0 {
			r.ConnectMS = round1(float64(u.ConnectUS) / float64(u.Opened) / 1000)
		}
		if u.TLSN > 0 {
			r.TLSMS = round1(float64(u.TLSUS) / float64(u.TLSN) / 1000)
		}
		r.WaitMS = round1(max(mean-conn-tls, 0))
	}
	return r
}
