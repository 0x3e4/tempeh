package edge

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptrace"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
)

// connTimes is what one try of a request upstream took to get its
// connection: whether it was opened for it, the time to look the name up
// and connect, and the TLS handshake's. The trace's callbacks can run after
// the try is over (a connection dialled for it that another request took),
// hence atomics.
type connTimes struct {
	opened                      atomic.Bool
	start, connect, tlsAt, tlsD atomic.Int64 // ns since base; durations in ns
	base                        time.Time
}

// trace counts the try's connections at t, and times one it opens.
func (c *connTimes) trace(t *target) *httptrace.ClientTrace {
	c.base = time.Now()
	now := func() int64 { return max(int64(time.Since(c.base)), 1) } // monotonic, never 0
	begin := func() { c.start.CompareAndSwap(0, now()) }
	return &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) {
			if i.Reused {
				t.connsReused.Add(1)
				return
			}
			t.connsNew.Add(1)
			c.opened.Store(true)
		},
		DNSStart:     func(httptrace.DNSStartInfo) { begin() },
		ConnectStart: func(string, string) { begin() },
		ConnectDone: func(_, _ string, err error) {
			if s := c.start.Load(); err == nil && s != 0 {
				c.connect.Store(now() - s)
			}
		},
		TLSHandshakeStart: func() { c.tlsAt.Store(now()) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if s := c.tlsAt.Load(); err == nil && s != 0 {
				c.tlsD.Store(now() - s)
			}
		},
	}
}

// got is what the try's connection took, read once the try is over: opened
// only for a connection this try dialled itself (another, fresh from a dial
// of another request, has no times of its own here).
func (c *connTimes) got() (opened bool, connect, handshake time.Duration) {
	connect = time.Duration(c.connect.Load())
	if !c.opened.Load() || connect <= 0 {
		return false, 0, 0
	}
	return true, connect, time.Duration(c.tlsD.Load())
}

// upstreamFailure names why the upstream gave no answer: no_server (every
// address in maintenance), connect (it could not be reached), tls (the
// handshake failed), timeout (no answer in time), closed (it closed the
// connection, or reset it), other.
func upstreamFailure(err error) string {
	var op *net.OpError
	var ne net.Error
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	switch {
	case errors.Is(err, errNoServer):
		return "no_server"
	case errors.As(err, &cert) || errors.As(err, &record) || errors.As(err, &alert):
		return "tls"
	case errors.As(err, &op) && op.Op == "remote error":
		// An alert the upstream sent in the handshake: crypto/tls's type
		// for it is not exported (AlertError is QUIC's).
		return "tls"
	case errors.As(err, &op) && op.Op == "dial":
		return "connect"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return "closed"
	}
	return "other"
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// upstreamOf is what the upstream did for a request, for its event: its
// answer's time (none for one the cache answered without it), or why
// there was none.
func upstreamOf(rc *reqCtx) events.Upstream {
	var u events.Upstream
	switch {
	case rc.ttfb > 0 && !rc.servedFromCache():
		u.MS, u.Status = ms(rc.ttfb), rc.upStatus
		if rc.upOpened {
			u.Opened, u.ConnectMS, u.TLSMS = true, ms(rc.upConnect), ms(rc.upTLS)
		}
	case rc.upFailed != "":
		u.Error = rc.upFailed
	}
	return u
}
