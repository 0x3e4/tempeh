// Package edge is the data plane: it accepts client connections, builds the
// request model, asks the engine for a decision and forwards allowed
// requests upstream.
package edge

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/0x3e4/tempeh/internal/fingerprint"
)

// ListenTCP opens a plain TCP listener, never a Multipath TCP one. Go
// listens with MPTCP by default since 1.24 where the kernel has it, and
// CVE-2026-98432 showed what a kernel bug reachable through an MPTCP
// listener can do. tempeh has no use for MPTCP: it usually sits behind a
// load balancer, and its TCP fingerprint reads TCP's own socket options.
func ListenTCP(addr string) (net.Listener, error) { return listen(addr, nil) }

// listenTCP is ListenTCP that keeps each client's SYN where the kernel can
// (listenControl), for the edge.
func listenTCP(addr string) (net.Listener, error) { return listen(addr, listenControl) }

func listen(addr string, control func(network, address string, c syscall.RawConn) error) (net.Listener, error) {
	lc := net.ListenConfig{Control: control}
	lc.SetMultipathTCP(false)
	return lc.Listen(context.Background(), "tcp", addr)
}

// captureListener wraps accepted connections so the bytes of the TLS
// ClientHello can be observed on their way into crypto/tls, which does not
// expose the raw handshake itself.
type captureListener struct {
	net.Listener
	// plain: the HTTP listener. Only the head of the first HTTP/1.1
	// request is read; the SYN and round trips are not, since a reverse
	// proxy in front usually makes them its own.
	plain bool
}

func (l captureListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	cc := &captureConn{Conn: c, plain: l.plain}
	// Only a client's own TCP connection: behind the PROXY protocol, the
	// SYN and the round trips are the load balancer's.
	if tc, ok := c.(*net.TCPConn); ok && !l.plain {
		cc.tcp = tc
		cc.syn = fingerprint.ParseSYN(savedSYN(tc))
	}
	return cc, nil
}

type captureConn struct {
	net.Conn
	mu  sync.Mutex
	cap fingerprint.Capture
	h2  fingerprint.H2Capture // fed by tlsConn, after TLS
	// h1 reads the first HTTP/1.1 request: fed here on the HTTP listener,
	// by tlsConn after TLS when the connection is not HTTP/2.
	h1    fingerprint.H1Capture
	plain bool

	tcp *net.TCPConn     // nil behind the PROXY protocol
	syn *fingerprint.SYN // nil: unknown
	// wrote is when tempeh sent its first handshake flight; tlsRTT how long
	// the client took to answer it: one round trip to the far end of the
	// TLS session, wherever TCP ends.
	wrote  time.Time
	tlsRTT time.Duration
	rtt    sync.Once
	tcpRTT time.Duration
}

func (c *captureConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.plain {
			if !c.h1.Done() {
				c.h1.Feed(p[:n])
			}
			c.mu.Unlock()
			return n, err
		}
		if !c.cap.Done() {
			c.cap.Feed(p[:n])
		}
		if !c.wrote.IsZero() && c.tlsRTT == 0 {
			c.tlsRTT = time.Since(c.wrote)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *captureConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.wrote.IsZero() {
		c.wrote = time.Now()
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// hello returns the parsed ClientHello, or nil.
func (c *captureConn) hello() *fingerprint.ClientHello {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cap.Hello
}

// http2 returns what the first frames of the HTTP/2 connection said, or nil.
func (c *captureConn) http2() *fingerprint.H2 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.h2.H2
}

// http1 returns what the head of the connection's first HTTP/1.1 request
// said, or nil.
func (c *captureConn) http1() *fingerprint.H1 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.h1.H1
}

// tlsListener terminates TLS on the connections it accepts and hands each
// to net/http as a tlsConn, so tempeh sees what the client sends after
// the handshake (the first HTTP/2 frames). net/http treats any connection
// with ConnectionState as TLS: it runs the handshake (HandshakeContext,
// under the server's timeouts), sets Request.TLS and serves HTTP/2 on it
// when ALPN chose h2, all as for a *tls.Conn.
type tlsListener struct {
	net.Listener
	config *tls.Config
}

func (l tlsListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	cc, _ := c.(*captureConn)
	return &tlsConn{Conn: tls.Server(c, l.config), cc: cc}, nil
}

// tlsConn is a server-side TLS connection whose plaintext reads go to the
// connection's H2 capture until it has the first request; an HTTP/1.1
// connection ends the capture with its first bytes.
type tlsConn struct {
	*tls.Conn
	cc *captureConn // nil without the capturing listener
}

func (c *tlsConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.cc != nil {
		c.cc.mu.Lock()
		if !c.cc.h2.Done() {
			c.cc.h2.Feed(p[:n])
		}
		if c.cc.h2.Done() && c.cc.h2.H2 == nil && !c.cc.h1.Done() {
			c.cc.h1.Feed(p[:n]) // not HTTP/2: the first HTTP/1.1 request
		}
		c.cc.mu.Unlock()
	}
	return n, err
}

// rtts returns the kernel's round-trip time to the TCP peer, read once at
// the first request, and the TLS round trip; 0 when unknown.
func (c *captureConn) rtts() (tcp, tls time.Duration) {
	if c.tcp != nil {
		c.rtt.Do(func() { c.tcpRTT = kernelRTT(c.tcp) })
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tcpRTT, c.tlsRTT
}

type connKey struct{}

// connContext stores the capturing connection in each request's context.
// For TLS listeners net/http hands us the tlsConn (or, from ServeTLS, the
// *tls.Conn); NetConn unwraps either.
func connContext(ctx context.Context, c net.Conn) context.Context {
	switch tc := c.(type) {
	case *tlsConn:
		c = tc.NetConn()
	case *tls.Conn:
		c = tc.NetConn()
	}
	if cc, ok := c.(*captureConn); ok {
		return context.WithValue(ctx, connKey{}, cc)
	}
	return ctx
}

func connFrom(ctx context.Context) *captureConn {
	cc, _ := ctx.Value(connKey{}).(*captureConn)
	return cc
}

func helloFrom(ctx context.Context) *fingerprint.ClientHello {
	if cc := connFrom(ctx); cc != nil {
		return cc.hello()
	}
	if c := h3From(ctx); c != nil { // HTTP/3: crypto/tls read it for quic-go
		return c.get()
	}
	return nil
}

// listenUDP opens the UDP socket HTTP/3 runs on, shared by the workers on
// the host where the kernel allows (udpControl).
func listenUDP(addr string) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: udpControl}
	return lc.ListenPacket(context.Background(), "udp", addr)
}
