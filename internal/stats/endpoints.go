package stats

import (
	"sort"
	"strings"
)

// The endpoints: what the upstream (or the cache in its place) answered,
// by method, host and route (cost.Template: /api/items/:id), with how
// fast and how well. Like the top tables, a minute and a day keep the
// busiest only (Space-Saving), each with its own latency histogram;
// requests tempeh answered itself (blocked, challenged) are not in them,
// or a scanner's guesses would push the site's own endpoints out.

// endpoint counts one endpoint of a minute or a day.
type endpoint struct {
	// N is the Space-Saving count; Over is the part of it taken over from
	// the endpoint it replaced, so N-Over were counted with their classes.
	N    uint64 `json:"n"`
	Over uint64 `json:"o,omitempty"`
	// The answers by class, those from the cache, and the requests the
	// upstream gave no answer.
	C4     uint64 `json:"4,omitempty"`
	C5     uint64 `json:"5,omitempty"`
	Cached uint64 `json:"c,omitempty"`
	Failed uint64 `json:"f,omitempty"`
	// Lat counts the upstream's answers by bucket of latencyBounds from
	// bucket Lo: an endpoint's answers keep to a few buckets, and a
	// minute holds many endpoints.
	Lo  int      `json:"lo,omitempty"`
	Lat []uint64 `json:"l,omitempty"`
}

// endpointMethods are the methods an endpoint is named with; any other is
// OTHER, as the method is the client's writing.
var endpointMethods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}

// endpointKey names the endpoint of an observation: method, host and
// route; "" for one the upstream did not answer and the cache did not.
func endpointKey(o *Observation) string {
	if o.Route == "" || o.Host == "" || o.UpstreamMS <= 0 && o.UpstreamError == "" && !o.Cached {
		return ""
	}
	m := o.Method
	if !endpointMethods[m] {
		m = "OTHER"
	}
	return cutPath(m + " " + o.Host + o.Route)
}

// count adds an observation to e, not its N (the table's): the classes
// of the upstream's answers by the status it sent, of the cache's by the
// one the client got.
func (e *endpoint) count(o *Observation) {
	s := o.Status
	if o.UpstreamMS > 0 {
		s = upstreamStatus(o)
	}
	switch {
	case o.UpstreamError != "":
		e.Failed++
	case s >= 500 && s <= 599:
		e.C5++
	case s >= 400 && s <= 499:
		e.C4++
	}
	if o.Cached {
		e.Cached++
	}
	if o.UpstreamMS > 0 {
		e.addLat(latencyBucket(o.UpstreamMS), 1)
	}
}

// addLat counts n answers in bucket i, widening the histogram's span.
func (e *endpoint) addLat(i int, n uint64) {
	switch {
	case len(e.Lat) == 0:
		e.Lo, e.Lat = i, []uint64{0}
	case i < e.Lo:
		e.Lat = append(make([]uint64, e.Lo-i, e.Lo-i+len(e.Lat)), e.Lat...)
		e.Lo = i
	case i >= e.Lo+len(e.Lat):
		e.Lat = append(e.Lat, make([]uint64, i-e.Lo-len(e.Lat)+1)...)
	}
	e.Lat[i-e.Lo] += n
}

// merge adds o to e, N and Over included.
func (e *endpoint) merge(o *endpoint) {
	e.N += o.N
	e.Over += o.Over
	e.C4 += o.C4
	e.C5 += o.C5
	e.Cached += o.Cached
	e.Failed += o.Failed
	for j, c := range o.Lat {
		if c > 0 {
			e.addLat(o.Lo+j, c)
		}
	}
}

// countEndpoints adds the counts of the endpoints of src to dst: what
// the busiest are picked by, before their details are summed up.
func countEndpoints(dst map[string]uint64, src map[string]*endpoint) {
	for k, e := range src {
		dst[k] += e.N
	}
}

// valid holds an endpoint read from the store to what this one could
// have counted: another worker's writing, and a histogram's span past
// latencyBounds would be a slice as long as it says.
func (e *endpoint) valid() *endpoint {
	c := *e
	c.Over = min(c.Over, c.N)
	if c.Lo < 0 || c.Lo >= latencyBuckets || len(c.Lat) > latencyBuckets-c.Lo {
		c.Lo, c.Lat = 0, nil
	} else {
		c.Lat = append([]uint64(nil), c.Lat...)
	}
	return &c
}

// endpoints is a table of the busiest endpoints, k at most.
type endpoints struct {
	m map[string]*endpoint
	k int
}

// add counts o under key, replacing the endpoint counted least when the
// table is full (Space-Saving, as topK). A route the upstream does not
// know (404, 405) is counted only once it is in the table: a scanner's
// guesses, answered by the upstream, would push the site's endpoints out.
func (t *endpoints) add(key string, o *Observation) {
	if key == "" || t.k <= 0 {
		return
	}
	if t.m == nil {
		t.m = make(map[string]*endpoint, t.k)
	}
	e := t.m[key]
	if e == nil {
		if s := upstreamStatus(o); s == 404 || s == 405 {
			return
		}
		if len(t.m) < t.k {
			e = &endpoint{}
		} else {
			minKey, minN := "", ^uint64(0)
			for k, x := range t.m {
				if x.N < minN || x.N == minN && k < minKey {
					minKey, minN = k, x.N
				}
			}
			delete(t.m, minKey)
			e = &endpoint{N: minN, Over: minN}
		}
		t.m[key] = e
	}
	e.N++
	e.count(o)
}

// heldEndpoints is m read from the store: at most k, each valid.
func heldEndpoints(m map[string]*endpoint, k int) map[string]*endpoint {
	out := make(map[string]*endpoint, min(len(m), k))
	for key, e := range m {
		if len(out) >= k {
			break
		}
		if e != nil && key != "" {
			out[key] = e.valid()
		}
	}
	return out
}

// trimEndpoints keeps the k busiest of m.
func trimEndpoints(m map[string]*endpoint, k int) map[string]*endpoint {
	if len(m) <= k {
		return m
	}
	keys := sortedEndpoints(m)
	out := make(map[string]*endpoint, k)
	for _, key := range keys[:k] {
		out[key] = m[key]
	}
	return out
}

// sortedEndpoints is m's keys by descending N, ties by key.
func sortedEndpoints(m map[string]*endpoint) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := m[keys[i]], m[keys[j]]
		if a.N != b.N {
			return a.N > b.N
		}
		return keys[i] < keys[j]
	})
	return keys
}

// EndpointReport is one endpoint of a report's window.
type EndpointReport struct {
	Method string `json:"method"`
	Host   string `json:"host"`
	Route  string `json:"route"`
	// Requests is approximate as a top table's count, overestimated by
	// what it took over; Counted are those counted with their classes,
	// what the shares are of.
	Requests uint64 `json:"requests"`
	Counted  uint64 `json:"counted"`
	// The answers of class 4xx and 5xx, those from the cache, and the
	// requests the upstream gave no answer.
	Status4xx uint64 `json:"status_4xx"`
	Status5xx uint64 `json:"status_5xx"`
	Cached    uint64 `json:"cached"`
	Failed    uint64 `json:"failed"`
	// The upstream's answers timed and the time under which half and 95 in
	// 100 of them came, in ms (0 without).
	Answers uint64  `json:"answers"`
	P50     float64 `json:"p50_ms"`
	P95     float64 `json:"p95_ms"`
	// Series has the requests of each step of the report's series.
	Series []uint64 `json:"series"`
}

// splitEndpoint takes an endpoint's key apart.
func splitEndpoint(key string) (method, host, route string) {
	method, rest, _ := strings.Cut(key, " ")
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return method, rest[:i], rest[i:]
	}
	return method, rest, ""
}

// endpointReport sums up e.
func endpointReport(key string, e *endpoint, steps int) EndpointReport {
	method, host, route := splitEndpoint(key)
	r := EndpointReport{Method: method, Host: host, Route: route, Requests: e.N, Counted: e.N - min(e.Over, e.N),
		Status4xx: e.C4, Status5xx: e.C5, Cached: e.Cached, Failed: e.Failed, Series: make([]uint64, steps)}
	if len(e.Lat) > 0 {
		u := Upstream{Latency: make([]uint64, e.Lo+len(e.Lat))}
		copy(u.Latency[e.Lo:], e.Lat)
		r.Answers = u.answers()
		if r.Answers > 0 {
			r.P50, r.P95 = round1(u.quantile(0.50)), round1(u.quantile(0.95))
		}
	}
	return r
}

// endpointRows picks the n busiest of counts (countEndpoints) and sums
// up those alone, with a series of steps steps: fill calls add with each
// step's index and each of that step's tables. A window of a day has a
// table a minute, and their details are summed for n endpoints only.
func endpointRows(counts map[string]uint64, n, steps int, fill func(add func(step int, m map[string]*endpoint))) []EndpointReport {
	top := Sorted(counts, n)
	sum := make(map[string]*endpoint, len(top))
	series := make(map[string][]uint64, len(top))
	for _, kv := range top {
		sum[kv.Key], series[kv.Key] = &endpoint{}, make([]uint64, steps)
	}
	fill(func(step int, m map[string]*endpoint) {
		for k, e := range m {
			s := sum[k]
			if s == nil {
				continue
			}
			s.merge(e)
			if step >= 0 && step < steps {
				series[k][step] += e.N
			}
		}
	})
	out := make([]EndpointReport, len(top))
	for i, kv := range top {
		out[i] = endpointReport(kv.Key, sum[kv.Key], 0)
		out[i].Series = series[kv.Key]
	}
	return out
}

// endpointsOfHost is the endpoints of m on host, for a host's report of
// the days, which keep tables for all hosts only; m itself without a host.
func endpointsOfHost(m map[string]*endpoint, host string) map[string]*endpoint {
	if host == "" {
		return m
	}
	out := map[string]*endpoint{}
	for k, e := range m {
		if _, h, _ := splitEndpoint(k); h == host {
			out[k] = e
		}
	}
	return out
}
