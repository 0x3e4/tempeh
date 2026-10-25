// Package edge is the data plane: it accepts client connections, builds the
// request model, asks the engine for a decision and forwards allowed
// requests upstream.
package edge

import (
	"context"
	"crypto/tls"
	"net"
	"sync"

	"github.com/0x3e4/tempeh/internal/fingerprint"
)

// captureListener wraps accepted connections so the bytes of the TLS
// ClientHello can be observed on their way into crypto/tls, which does not
// expose the raw handshake itself.
type captureListener struct {
	net.Listener
}

func (l captureListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &captureConn{Conn: c}, nil
}

type captureConn struct {
	net.Conn
	mu  sync.Mutex
	cap fingerprint.Capture
}

func (c *captureConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if !c.cap.Done() {
			c.cap.Feed(p[:n])
		}
		c.mu.Unlock()
	}
	return n, err
}

// hello returns the parsed ClientHello, or nil.
func (c *captureConn) hello() *fingerprint.ClientHello {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cap.Hello
}

type connKey struct{}

// connContext stores the capturing connection in each request's context.
// For TLS listeners net/http hands us the *tls.Conn; NetConn unwraps it.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if cc, ok := c.(*captureConn); ok {
		return context.WithValue(ctx, connKey{}, cc)
	}
	return ctx
}

func helloFrom(ctx context.Context) *fingerprint.ClientHello {
	if cc, ok := ctx.Value(connKey{}).(*captureConn); ok {
		return cc.hello()
	}
	return nil
}
