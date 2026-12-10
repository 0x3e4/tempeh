package edge

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
)

// edgeConns are the TCP connections the edge has open to upstreams, by
// both ends. When a route leads to one of tempeh's own listeners (the MCP
// listener published through the edge), the listener finds the
// connection here and takes the client the edge found (edgeClientHeader),
// with no trusted_proxies entry for tempeh's own address: trusting loopback
// would let every local program, and a request forgery in an app on the
// host, speak for any client on the edge too. Both ends of a TCP
// connection name it alone while it is open, so no other program's
// connection can pass for one of these.
var edgeConns sync.Map // connEnds -> struct{}

// connEnds are a TCP connection's two ends, as its dialer sees them.
type connEnds struct{ from, to netip.AddrPort }

// edgeConn is a connection the edge dialed, let go of in edgeConns when
// it closes.
type edgeConn struct {
	net.Conn
	ends connEnds
	once sync.Once
}

func (c *edgeConn) Close() error {
	c.once.Do(func() { edgeConns.Delete(c.ends) })
	return c.Conn.Close()
}

// trackedDial is dial, its TCP connections noted in edgeConns.
func trackedDial(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return c, err
		}
		from, ok1 := addrPort(c.LocalAddr())
		to, ok2 := addrPort(c.RemoteAddr())
		if !ok1 || !ok2 {
			return c, nil
		}
		ends := connEnds{from, to}
		edgeConns.Store(ends, struct{}{})
		return &edgeConn{Conn: c, ends: ends}, nil
	}
}

// addrPort is a TCP address as an AddrPort, IPv4 unmapped.
func addrPort(a net.Addr) (netip.AddrPort, bool) {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := t.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.IsValid()
}

// edgeClientHeader carries, on every request the edge passes on, the
// client it found, after edgeToken. X-Real-IP is not it: pseudo_ipv4:
// overwrite puts a pseudo IPv4 there. A client's own X-Tempeh-* never
// reaches the upstream (untrustedHeader), and country_header may not be
// one of them.
const edgeClientHeader = "X-Tempeh-Edge-Client"

// edgeToken marks this process's edgeClientHeader. Every upstream sees
// it, so it keeps out only a program that is none of them and took over
// the ends of a connection the edge had (its port given back on a reset,
// before the edge closed it).
var edgeToken = rand.Text()

// fromOwnEdge is, for a request to one of tempeh's own listeners that
// came over a connection the edge dialed, the client the edge named in
// edgeClientHeader.
func fromOwnEdge(r *http.Request) (netip.Addr, bool) {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return netip.Addr{}, false
	}
	to, ok := addrPort(local)
	if !ok {
		return netip.Addr{}, false
	}
	from, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if _, ok := edgeConns.Load(connEnds{from, to}); !ok {
		return netip.Addr{}, false
	}
	token, ip, _ := strings.Cut(r.Header.Get(edgeClientHeader), " ")
	if subtle.ConstantTimeCompare([]byte(token), []byte(edgeToken)) != 1 {
		return netip.Addr{}, false
	}
	client, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, false
	}
	return client.Unmap(), true
}
