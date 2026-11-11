package edge

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

// target is one address of an upstream.
type target struct {
	url *url.URL
	rt  http.RoundTripper
	// down is when the address may be tried again after it failed, in
	// Unix nanoseconds; 0 while it answers.
	down atomic.Int64
}

// RoundTrip sends a request to one of the upstream's addresses. They take
// requests in turn; one that failed to answer (no connection, a broken
// one, no answer in time) is left out for failFor and tried again after,
// and while every one is out the one out longest is tried. A request the
// address never got (it could not connect), or a GET, HEAD or OPTIONS
// without a body that got no answer, goes on to the next address: the
// first is never sent twice with a body it may have read.
func (u *upstream) RoundTrip(r *http.Request) (*http.Response, error) {
	if len(u.targets) == 1 {
		return u.targets[0].rt.RoundTrip(r)
	}
	tried := make([]bool, len(u.targets))
	var err error
	for range u.targets {
		i := u.pick(tried)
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
		if resp, err = t.rt.RoundTrip(&out); err == nil {
			u.answered(t)
			return resp, nil
		}
		if r.Context().Err() != nil {
			return nil, err // the client went away: not the address's fault
		}
		u.failed(t, err)
		if !again(r, err) {
			return nil, err
		}
	}
	return nil, err
}

// pick is the next address in turn that is not out and not tried yet, or,
// when every untried one is out, the one out longest.
func (u *upstream) pick(tried []bool) int {
	n := len(u.targets)
	start := int(u.next.Add(1) % uint64(n))
	now := time.Now().UnixNano()
	best, bestDown := -1, int64(0)
	for k := range n {
		i := (start + k) % n
		if tried[i] {
			continue
		}
		down := u.targets[i].down.Load()
		if down == 0 || down <= now {
			return i
		}
		if best < 0 || down < bestDown {
			best, bestDown = i, down
		}
	}
	return best
}

func (u *upstream) failed(t *target, err error) {
	if t.down.Swap(time.Now().Add(u.failFor).UnixNano()) == 0 {
		u.log.Warn("upstream address left out", "upstream", redactedURL(t.url), "for", u.failFor.String(), "err", err)
	}
}

func (u *upstream) answered(t *target) {
	if t.down.Load() != 0 && t.down.Swap(0) != 0 {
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

// UpstreamTarget is one address of an upstream, and whether it answers.
type UpstreamTarget struct {
	URL  string `json:"url"`
	Up   bool   `json:"up"`
	Host string `json:"host,omitempty"` // the route's host; "" for the main upstream
}

// UpstreamTargets lists the addresses of the main upstream and of the
// routes in tempeh.yaml and added at runtime, without credentials.
func (s *Server) UpstreamTargets() []UpstreamTarget {
	now := time.Now().UnixNano()
	var out []UpstreamTarget
	add := func(host string, u *upstream) {
		for _, t := range u.targets {
			d := t.down.Load()
			out = append(out, UpstreamTarget{URL: redactedURL(t.url), Up: d == 0 || d <= now, Host: host})
		}
	}
	add("", s.upstream)
	for host, u := range s.routes().m {
		add(host, u)
	}
	return out
}
