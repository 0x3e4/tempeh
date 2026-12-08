package edge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/state"
)

// target is one address of an upstream.
type target struct {
	url    *url.URL
	rt     http.RoundTripper
	grpcRT http.RoundTripper // for gRPC calls (network.grpc): HTTP/2 only
	weight int               // its share of the requests, 1 to 100
	backup bool              // only while every other address is out
	// down is when the address may be tried again after a request failed
	// there, in Unix nanoseconds; 0 while it answers.
	down atomic.Int64
	// why says what left it out last: the request's error or the check's.
	why atomic.Pointer[string]

	// The health check: checkRT asks it at checkURL (another port,
	// perhaps), sick says it failed fall checks in a row and has not passed
	// rise since.
	checkRT   http.RoundTripper
	checkURL  *url.URL
	sick      atomic.Bool
	nextCheck atomic.Int64
	checking  atomic.Bool
	passes    int // in a row; only the check running changes them
	fails     int

	// id names it in a sticky cookie (setBalance); inflight counts its
	// requests until their responses are done; upSince is when it came
	// back, for slow_start (Unix nanoseconds; 0: at full weight).
	id       string
	cookieID atomic.Pointer[keyedID] // its name in the sticky cookie, under the key it was made with
	inflight atomic.Int64
	// connsNew and connsReused count the connections its requests took:
	// opened for them, or kept open from one before (keep-alive, HTTP/2).
	connsNew, connsReused atomic.Int64
	upSince               atomic.Int64
	// addr is the address it is drained or put in maintenance under
	// (state.ServerAddress); held says it was, last it was asked, so its
	// return starts a slow start.
	addr string
	held atomic.Bool
}

// out reports whether the address is left out at now (Unix nanoseconds):
// its health check fails, or a request failed there within failFor.
func (t *target) out(now int64) bool {
	d := t.down.Load()
	return t.sick.Load() || d != 0 && d > now
}

// schedule is the order the addresses that are no backup take requests
// in, by weight, spread out (nginx's smooth weighted round robin): weights
// 3 and 1 give a, a, b, a rather than a, a, a, b.
func schedule(ts []*target) []int {
	total := 0
	for _, t := range ts {
		if !t.backup {
			total += t.weight
		}
	}
	current := make([]int, len(ts))
	out := make([]int, 0, total)
	for range total {
		best := -1
		for i, t := range ts {
			if t.backup {
				continue
			}
			current[i] += t.weight
			if best < 0 || current[i] > current[best] {
				best = i
			}
		}
		current[best] -= total
		out = append(out, best)
	}
	return out
}

// RoundTrip sends a request to one of the upstream's addresses. They take
// requests in turn, by weight; one that is left out (it failed its health
// check, or a request failed there within failFor) is skipped, backups
// take requests only while every other address is out, and while every
// one is out the one that may be tried again soonest is. A request the
// address never got (it could not connect), or a GET, HEAD or OPTIONS without a body
// that got no answer, goes on to the next address: none is sent twice
// with a body the first may have read.
func (u *upstream) RoundTrip(r *http.Request) (*http.Response, error) {
	d := u.responseTimeout(r)
	rc, _ := r.Context().Value(reqKey{}).(*reqCtx)
	if len(u.targets) == 1 {
		if u.hold(u.targets[0]) == state.ServerMaintenance {
			return nil, errNoServer
		}
		return u.send(u.targets[0], r, d, rc)
	}
	tried := make([]bool, len(u.targets))
	err := errNoServer
	for range u.targets {
		i := u.pick(tried, rc)
		if i < 0 {
			break // the rest are in maintenance
		}
		tried[i] = true
		t := u.targets[i]
		out := *r
		to := *r.URL
		to.Scheme, to.Host = t.url.Scheme, t.url.Host
		out.URL = &to
		if u.ownHost {
			out.Host = t.url.Host
		}
		var resp *http.Response
		if resp, err = u.send(t, &out, d, rc); err == nil {
			u.answered(t)
			return resp, nil
		}
		if r.Context().Err() != nil || rc != nil && rc.bodyFailed.Load() || errors.As(err, new(errVisitorSlow)) || grpcNotTheUpstreams(rc, err) {
			// The client went away, or its body ended on its side (tempeh
			// refused the rest, or it stopped sending): not the address's
			// fault, and no other address would fare better.
			// A gRPC call the upstream did not take (grpcNotTheUpstreams)
			// neither.
			return nil, err
		}
		u.failed(t, err)
		if !again(r, err) {
			return nil, err
		}
	}
	return nil, err
}

// send sends r to t, counting it in flight there until its response is
// done, and makes a sticky visitor stay with t.
func (u *upstream) send(t *target, r *http.Request, d time.Duration, rc *reqCtx) (*http.Response, error) {
	t.inflight.Add(1)
	var c connTimes
	r = r.WithContext(httptrace.WithClientTrace(r.Context(), c.trace(t)))
	rt := t.rt
	if rc != nil && rc.grpc && t.grpcRT != nil {
		rt = t.grpcRT
	}
	resp, err := roundTripWithin(rt, r, d)
	if err != nil {
		t.inflight.Add(-1)
		return nil, err
	}
	if rc != nil {
		rc.upOpened, rc.upConnect, rc.upTLS = c.got()
	}
	resp.Body = &inFlight{ReadCloser: resp.Body, done: func() { t.inflight.Add(-1) }}
	u.stickTo(rc, t)
	return resp, nil
}

// pick is the address a request goes to, of those not tried yet and not
// left out: the one its sticky cookie names; else by the client (sticky:
// client), the fewest in flight (least_conn) or the next in turn (by
// weight); else a backup that is not left out; else, all of them out, the
// one that may be tried again soonest (a failed health check counts as
// out the longest).
func (u *upstream) pick(tried []bool, rc *reqCtx) int {
	now := time.Now().UnixNano()
	if i := u.stuck(rc, tried, now); i >= 0 {
		return i
	}
	i := -1
	switch {
	case u.sticky == config.StickyClient:
		i = u.byClient(rc, tried, now)
	case u.method == config.BalanceLeastConn:
		i = u.leastConn(tried, now)
	}
	if i < 0 {
		i = u.inTurn(tried, now)
	}
	if i >= 0 {
		return i
	}
	for i, t := range u.targets {
		if t.backup && u.usable(i, tried, now) {
			return i
		}
	}
	// The last resort: an address left out, or drained, but never one in
	// maintenance. -1 when every one is.
	best, bestAt := -1, int64(0)
	for i, t := range u.targets {
		if tried[i] || u.hold(t) == state.ServerMaintenance {
			continue
		}
		at := t.down.Load()
		if t.sick.Load() {
			at = 1<<63 - 1
		}
		if best < 0 || at < bestAt {
			best, bestAt = i, at
		}
	}
	return best
}

func (u *upstream) failed(t *target, err error) {
	why := err.Error()
	t.why.Store(&why)
	if t.down.Swap(time.Now().Add(u.failFor).UnixNano()) == 0 {
		u.log.Warn("upstream address left out", "upstream", redactedURL(t.url), "for", u.failFor.String(), "err", err)
	}
}

func (u *upstream) answered(t *target) {
	if t.down.Load() != 0 && t.down.Swap(0) != 0 {
		u.cameBack(t)
		if !t.sick.Load() {
			t.why.Store(nil)
		}
		u.log.Info("upstream address answers again", "upstream", redactedURL(t.url))
	}
}

// again says whether a request that failed at one address may go to the
// next: when it never reached the first (it could not connect), or when
// it is a GET, HEAD or OPTIONS without a body and got no answer in a
// broken connection. Not after a timeout: the next would wait as long.
func again(r *http.Request, err error) bool {
	if r.Body != nil && r.Body != http.NoBody {
		return false // read by the first address, perhaps: not sent twice
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// checkUpstreams runs the health checks of every upstream that has one,
// the main upstream's and the routes', until ctx ends: each address every
// interval, a check at a time.
func (s *Server) checkUpstreams(ctx context.Context) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now().UnixNano()
		for _, u := range s.allUpstreams() {
			if u.health.Path == "" {
				continue
			}
			for _, t := range u.targets {
				if t.nextCheck.Load() > now || !t.checking.CompareAndSwap(false, true) {
					continue
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					u.check(ctx, t)
				}()
			}
		}
	}
}

// allUpstreams are the main upstream, the backends routes name and the
// routes' own.
func (s *Server) allUpstreams() []*upstream {
	return append([]*upstream{s.upstream}, s.routes().routedUpstreams()...)
}

// check asks one address for the health check's path once, and takes it
// out after fall failures in a row, back after rise passes.
func (u *upstream) check(ctx context.Context, t *target) {
	h := u.health
	defer func() {
		t.nextCheck.Store(time.Now().Add(h.Interval).UnixNano())
		t.checking.Store(false)
	}()
	err := u.probe(ctx, t)
	if ctx.Err() != nil {
		return
	}
	if err == nil {
		t.fails, t.passes = 0, t.passes+1
		if t.sick.Load() && t.passes >= h.Rise {
			t.sick.Store(false)
			u.cameBack(t)
			t.down.Store(0)
			t.why.Store(nil)
			u.log.Info("upstream address passes its health check again", "upstream", redactedURL(t.url))
		}
		return
	}
	t.passes, t.fails = 0, t.fails+1
	why := "health check: " + err.Error()
	if t.fails >= h.Fall {
		t.why.Store(&why)
	}
	if !t.sick.Load() && t.fails >= h.Fall {
		t.sick.Store(true)
		u.log.Warn("upstream address fails its health check", "upstream", redactedURL(t.url), "path", h.Path, "err", err)
	}
}

// probe sends the health check to one address: a GET for its path, with
// the Host the check names, else the one requests get, else the address's
// own. A status the check takes passes: one it lists, or any 2xx or 3xx.
func (u *upstream) probe(ctx context.Context, t *target) error {
	h := u.health
	ctx, cancel := context.WithTimeout(ctx, h.Timeout)
	defer cancel()
	to := *t.checkURL
	to.Path, to.RawPath, to.RawQuery = h.Path, "", ""
	if p, q, ok := strings.Cut(h.Path, "?"); ok {
		to.Path, to.RawQuery = p, q
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, to.String(), nil)
	if err != nil {
		return err
	}
	switch {
	case h.Host != "":
		req.Host = h.Host
	case u.host != "" && !u.ownHost:
		req.Host = u.host
	default:
		req.Host = t.url.Host
	}
	req.Header.Set("User-Agent", "tempeh health check")
	resp, err := t.checkRT.RoundTrip(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if len(h.Status) > 0 && !slices.Contains(h.Status, resp.StatusCode) || len(h.Status) == 0 && (resp.StatusCode < 200 || resp.StatusCode > 399) {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// UpstreamTarget is one address of an upstream, and whether it is in use.
type UpstreamTarget struct {
	URL    string `json:"url"`
	Up     bool   `json:"up"`
	Weight int    `json:"weight"`
	Backup bool   `json:"backup,omitempty"`
	// Checked: it has a health check; Healthy says whether it passes.
	Checked bool   `json:"checked,omitempty"`
	Healthy bool   `json:"healthy,omitempty"`
	Host    string `json:"host,omitempty"`    // the route's host; "" for the main upstream or a backend
	Backend string `json:"backend,omitempty"` // the entry of backends it belongs to
	Route   string `json:"route,omitempty"`   // the name of the route of Host it belongs to
	// InFlight counts its requests whose responses are not done, on the
	// worker answering; Warming is the share of its weight it takes during
	// a slow start, in percent (0: all of it).
	InFlight int64 `json:"in_flight"`
	Warming  int   `json:"warming,omitempty"`
	// Address is what it is drained or put in maintenance under
	// (scheme://host:port).
	Address string `json:"address"`
	// Held says it is drained or in maintenance, by whom and why.
	Held *state.ServerState `json:"held,omitempty"`
	// Why says what left it out, while it is: a request's error or the
	// health check's. Until is when a request may go there again after
	// one failed.
	Why   string    `json:"why,omitempty"`
	Until time.Time `json:"until,omitzero"`
	// ConnsNew and ConnsReused count the connections its requests took on
	// the worker answering since the upstream was set up (the last reload
	// that changed it): opened for them, or kept open from one before.
	ConnsNew    int64 `json:"conns_new"`
	ConnsReused int64 `json:"conns_reused"`
}

// UpstreamTargets lists the addresses of the main upstream and of the
// routes in tempeh.yaml and added at runtime, without credentials.
func (s *Server) UpstreamTargets() []UpstreamTarget {
	now := time.Now().UnixNano()
	var out []UpstreamTarget
	add := func(host, backend, route string, u *upstream) {
		for _, t := range u.targets {
			x := UpstreamTarget{URL: redactedURL(t.url), Up: !t.out(now), Weight: t.weight, Backup: t.backup,
				Checked: u.health.Path != "", Healthy: u.health.Path != "" && !t.sick.Load(), Host: host, Backend: backend, Route: route,
				InFlight: t.inflight.Load(), Address: t.addr, ConnsNew: t.connsNew.Load(), ConnsReused: t.connsReused.Load()}
			if w := t.warmth(now, u.slowStart); w < 1 {
				x.Warming = int(w * 100)
			}
			if e, ok := s.Servers.State(t.addr); ok {
				x.Held = &e
			}
			if !x.Up {
				if w := t.why.Load(); w != nil {
					x.Why = *w
				}
				if d := t.down.Load(); d > now {
					x.Until = time.Unix(0, d).UTC()
				}
			}
			out = append(out, x)
		}
	}
	add("", "", "", s.upstream)
	rt := s.routes()
	for _, name := range slices.Sorted(maps.Keys(rt.backends)) {
		if u := rt.backends[name]; u != nil {
			add("", name, "", u)
		}
	}
	for _, host := range slices.Sorted(maps.Keys(rt.m)) {
		for _, r := range rt.m[host] {
			if r.backend == "" {
				add(host, "", r.name, r.up)
			}
		}
	}
	return out
}

// errNoServer is an upstream whose every address is in maintenance (or,
// with several, every one left is): tempeh answers 503.
var errNoServer = errors.New("no address of the upstream is in service: every one is in maintenance")
