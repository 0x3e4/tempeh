package edge

import (
	"net/http"
	"time"
)

// sendDeadline bounds each write of an answer to the client
// (limits.send_timeout): a client that takes nothing of it for that long
// is cut off, so one that stops reading does not hold the answer, its
// upstream connection or what tempeh holds of it (a kept answer, a page
// being converted) for as long as it likes. The whole answer may take
// longer, and so may the time between two writes: a stream that sends
// now and then (server-sent events, gRPC) is not cut off for waiting on
// its upstream. The deadline is set before a write and taken off after
// it; an HTTP/2 stream would be reset at its deadline even while
// nothing is being written.
type sendDeadline struct {
	http.ResponseWriter
	rc *http.ResponseController
	d  time.Duration
}

// newSendDeadline wraps w. A deadline a former answer on the connection
// left (HTTP/1.1 keeps the connection) is taken off first.
func newSendDeadline(w http.ResponseWriter, d time.Duration) *sendDeadline {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	return &sendDeadline{ResponseWriter: w, rc: rc, d: d}
}

func (w *sendDeadline) set()   { _ = w.rc.SetWriteDeadline(time.Now().Add(w.d)) }
func (w *sendDeadline) unset() { _ = w.rc.SetWriteDeadline(time.Time{}) }

func (w *sendDeadline) Write(p []byte) (int, error) {
	w.set()
	defer w.unset()
	return w.ResponseWriter.Write(p)
}

func (w *sendDeadline) WriteHeader(code int) {
	w.set()
	defer w.unset()
	w.ResponseWriter.WriteHeader(code)
}

func (w *sendDeadline) Flush() {
	w.set()
	defer w.unset()
	_ = w.rc.Flush()
}

// finish sets the deadline for what the server writes after the handler
// returned: the rest of a buffered answer, the end of an HTTP/2 stream.
// On a hijacked connection (a WebSocket's) it lands too, but only once
// the proxy's tunnel is over: the handler returns only then.
func (w *sendDeadline) finish() { w.set() }

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *sendDeadline) Unwrap() http.ResponseWriter { return w.ResponseWriter }
