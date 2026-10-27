package edge

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// proxyListener accepts the PROXY protocol from trusted peers: a TCP load
// balancer in front of several workers sends the client's address ahead of
// the client's bytes, so tempeh still sees the client (and its TLS
// handshake) as if it were connected directly. Connections from other
// peers are passed through untouched.
type proxyListener struct {
	net.Listener
	trusted func(netip.Addr) bool
}

func (l proxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if !l.trusted(peerAddr(c.RemoteAddr().String())) {
		return c, nil
	}
	return &proxyConn{Conn: c, r: bufio.NewReader(c)}, nil
}

// proxyHeaderTimeout bounds how long a trusted peer may take to send the
// header.
const proxyHeaderTimeout = 5 * time.Second

// proxyConn reads the header on first use, on the connection's own
// goroutine, so a slow peer never holds up Accept.
type proxyConn struct {
	net.Conn
	r      *bufio.Reader
	once   sync.Once
	remote net.Addr // nil: keep the peer's address (LOCAL or UNKNOWN)
	err    error
}

func (c *proxyConn) init() {
	c.once.Do(func() {
		c.Conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
		c.remote, c.err = readProxyHeader(c.r)
		c.Conn.SetReadDeadline(time.Time{})
		if c.err != nil {
			c.err = fmt.Errorf("PROXY protocol from %s: %w", c.Conn.RemoteAddr(), c.err)
		}
	})
}

func (c *proxyConn) Read(p []byte) (int, error) {
	c.init()
	if c.err != nil {
		return 0, c.err
	}
	return c.r.Read(p)
}

func (c *proxyConn) RemoteAddr() net.Addr {
	c.init()
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

var proxyV2Sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

// readProxyHeader parses a PROXY protocol v1 or v2 header and returns the
// client address it carries, or nil when the header says the connection
// is the proxy's own (v2 LOCAL, v1 UNKNOWN), such as a health check.
func readProxyHeader(r *bufio.Reader) (net.Addr, error) {
	sig, err := r.Peek(len(proxyV2Sig))
	if err != nil {
		return nil, fmt.Errorf("reading header: %w", err)
	}
	if bytes.Equal(sig, proxyV2Sig) {
		return readProxyV2(r)
	}
	if bytes.HasPrefix(sig, []byte("PROXY ")) {
		return readProxyV1(r)
	}
	return nil, errors.New("no PROXY header (is the peer in trusted_proxies a TCP load balancer sending one?)")
}

func readProxyV1(r *bufio.Reader) (net.Addr, error) {
	// The longest v1 header is 107 bytes including CRLF.
	var line []byte
	for len(line) < 107 {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
	}
	s, ok := strings.CutSuffix(string(line), "\r\n")
	if !ok {
		return nil, errors.New("v1 header too long or not terminated by CRLF")
	}
	f := strings.Split(s, " ")
	if len(f) >= 2 && f[1] == "UNKNOWN" {
		return nil, nil
	}
	if len(f) != 6 || (f[1] != "TCP4" && f[1] != "TCP6") {
		return nil, fmt.Errorf("malformed v1 header %q", s)
	}
	addr, err := netip.ParseAddr(f[2])
	if err != nil || addr.Is4() != (f[1] == "TCP4") {
		return nil, fmt.Errorf("bad v1 source address %q", f[2])
	}
	port, err := strconv.ParseUint(f[4], 10, 16)
	if err != nil {
		return nil, fmt.Errorf("bad v1 source port %q", f[4])
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(addr, uint16(port))), nil
}

func readProxyV2(r *bufio.Reader) (net.Addr, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	verCmd, fam := hdr[12], hdr[13]
	n := int(binary.BigEndian.Uint16(hdr[14:16]))
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	if verCmd>>4 != 2 {
		return nil, fmt.Errorf("unsupported v2 version %d", verCmd>>4)
	}
	switch verCmd & 0x0f {
	case 0: // LOCAL
		return nil, nil
	case 1: // PROXY
	default:
		return nil, fmt.Errorf("unsupported v2 command %d", verCmd&0x0f)
	}
	switch fam {
	case 0x11, 0x12: // TCP or UDP over IPv4
		if n < 12 {
			return nil, errors.New("short v2 IPv4 addresses")
		}
		addr := netip.AddrFrom4([4]byte(body[0:4]))
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(addr, binary.BigEndian.Uint16(body[8:10]))), nil
	case 0x21, 0x22: // over IPv6
		if n < 36 {
			return nil, errors.New("short v2 IPv6 addresses")
		}
		addr := netip.AddrFrom16([16]byte(body[0:16])).Unmap()
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(addr, binary.BigEndian.Uint16(body[32:34]))), nil
	default:
		// UNSPEC or a unix socket: no client address to use.
		return nil, nil
	}
}
