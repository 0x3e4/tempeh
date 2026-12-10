package edge

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// errResponseTimeout is an upstream that sent no response headers in time.
// It is a timeout to the rest of tempeh: 504, and no second address.
type errResponseTimeout struct{ after time.Duration }

func (e errResponseTimeout) Error() string {
	return fmt.Sprintf("no response headers within %s (timeout.response)", e.after)
}
func (errResponseTimeout) Timeout() bool   { return true }
func (errResponseTimeout) Temporary() bool { return true }

var _ net.Error = errResponseTimeout{}

// errVisitorSlow is an upstream request that failed while tempeh waited
// for the visitor's body: an upstream that gives a slow upload only so
// long (nginx's client_body_timeout, Apache's mod_reqtimeout) closed it.
// The visitor's slowness, not the address's fault.
type errVisitorSlow struct{ err error }

func (e errVisitorSlow) Error() string {
	return e.err.Error() + " (while the visitor's body was awaited)"
}
func (e errVisitorSlow) Unwrap() error { return e.err }

// roundTripWithin sends r with rt, and gives up when the upstream keeps
// it waiting for d: for its response headers, or to take the next part of
// the request body. What follows the headers (a long download, a stream)
// takes as long as it takes: the wait is per request, so a route may wait
// longer than its backend, where the transport's would hold for all.
//
// The wait does not run while tempeh waits for the visitor to send the
// next part of the body: an upload as slow as its read timeout allows is
// the visitor's time, not the upstream's, and must neither end in a 504
// nor count against the address.
func roundTripWithin(rt http.RoundTripper, r *http.Request, d time.Duration) (*http.Response, error) {
	if d <= 0 {
		return rt.RoundTrip(r)
	}
	ctx, cancel := context.WithCancel(r.Context())
	w := &headerWait{cancel: cancel, d: d}
	w.timer = time.AfterFunc(d, w.fire)
	out := r.WithContext(ctx)
	if r.Body != nil && r.Body != http.NoBody {
		out.Body = &waitedBody{ReadCloser: r.Body, w: w}
	}
	resp, err := rt.RoundTrip(out)
	fired, awaiting := w.finish()
	if fired { // it fired: whatever came, it came too late
		if err == nil {
			resp.Body.Close()
		}
		cancel()
		if r.Context().Err() != nil {
			return nil, r.Context().Err() // the client went away first
		}
		return nil, errResponseTimeout{d}
	}
	if err != nil {
		cancel()
		if awaiting {
			// The upstream gave up while tempeh waited for the visitor's
			// body (its own body timeout): the visitor's slowness.
			return nil, errVisitorSlow{err}
		}
		return nil, err
	}
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

// headerWait is roundTripWithin's wait on the upstream: d at a time,
// paused while the visitor's body is awaited, over once the headers came.
type headerWait struct {
	mu          sync.Mutex
	timer       *time.Timer
	cancel      context.CancelFunc
	d           time.Duration
	done, fired bool
	awaiting    bool // a read of the visitor's body is pending
}

// pause stops the wait while the visitor is to send.
func (w *headerWait) pause() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.awaiting = true
	if !w.done && !w.fired {
		w.timer.Stop()
	}
}

// resume starts the wait over: the upstream is to take what came, or, at
// the body's end, to answer.
func (w *headerWait) resume() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.awaiting = false
	if !w.done && !w.fired {
		w.timer.Reset(w.d)
	}
}

func (w *headerWait) fire() {
	w.mu.Lock()
	if w.done {
		w.mu.Unlock()
		return
	}
	w.fired = true
	w.mu.Unlock()
	w.cancel()
}

// finish ends the wait and reports whether it ran out first, and whether
// tempeh was waiting for the visitor's body then.
func (w *headerWait) finish() (fired, awaiting bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.done = true
	w.timer.Stop()
	return w.fired, w.awaiting
}

// waitedBody pauses the wait on the upstream while a read of the
// visitor's body is pending.
type waitedBody struct {
	io.ReadCloser
	w *headerWait
}

func (b *waitedBody) Read(p []byte) (int, error) {
	b.w.pause()
	n, err := b.ReadCloser.Read(p)
	b.w.resume()
	return n, err
}

// cancelOnClose ends a response's context once its body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// Write lets an upgraded connection's body (a WebSocket's, which is an
// io.ReadWriteCloser) be written through, as the proxy expects.
func (c *cancelOnClose) Write(p []byte) (int, error) {
	if w, ok := c.ReadCloser.(io.Writer); ok {
		return w.Write(p)
	}
	return 0, fmt.Errorf("response body is not writable")
}

// responseTimeout is how long r may wait for its response headers: its
// route's timeout.response, else its upstream's.
func (u *upstream) responseTimeout(r *http.Request) time.Duration {
	if rc, ok := r.Context().Value(reqKey{}).(*reqCtx); ok && rc.route.route != nil && rc.route.route.response > 0 {
		return rc.route.route.response
	}
	return u.response
}

// readTimeout is how long the request may take to arrive, body included:
// its route's timeout.read, else its upstream's; 0 for limits.read_timeout.
func (c routeChoice) readTimeout() time.Duration {
	if c.route != nil && c.route.read > 0 {
		return c.route.read
	}
	if c.up != nil {
		return c.up.read
	}
	return 0
}

// idleTimeout is how long an upgraded connection may carry nothing: its
// route's timeout.idle, else its upstream's, else defaultIdleTimeout.
func (c routeChoice) idleTimeout() time.Duration {
	if c.route != nil && c.route.idle > 0 {
		return c.route.idle
	}
	if c.up != nil && c.up.idle > 0 {
		return c.up.idle
	}
	return defaultIdleTimeout
}

// idleHijacker hands the proxy, for an upgraded connection (a WebSocket),
// the visitor's connection with a deadline that every byte either way
// moves on: one that carries nothing for idle is closed, and the proxy
// closes the upstream's with it.
type idleHijacker struct {
	http.ResponseWriter
	idle time.Duration
}

func (h idleHijacker) Unwrap() http.ResponseWriter { return h.ResponseWriter }

func (h idleHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(h.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	ic := &idleConn{Conn: conn, idle: h.idle}
	ic.extend()
	return ic, brw, nil
}

// idleConn is a connection whose deadline moves on with every byte.
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) extend() { _ = c.Conn.SetDeadline(time.Now().Add(c.idle)) }

func (c *idleConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.extend()
	}
	return n, err
}

func (c *idleConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.extend()
	}
	return n, err
}
