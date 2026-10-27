package edge

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func v2Header(cmd byte, fam byte, addrs []byte) string {
	h := append([]byte(nil), proxyV2Sig...)
	h = append(h, 0x20|cmd, fam, 0, 0)
	binary.BigEndian.PutUint16(h[14:], uint16(len(addrs)))
	return string(append(h, addrs...))
}

func TestReadProxyHeader(t *testing.T) {
	v4 := []byte{203, 0, 113, 7, 10, 0, 0, 2, 0x30, 0x39, 0x01, 0xbb} // 203.0.113.7:12345 -> 10.0.0.2:443
	v6 := make([]byte, 36)
	copy(v6, netip.MustParseAddr("2001:db8::7").AsSlice())
	binary.BigEndian.PutUint16(v6[32:], 40000)
	tlv := append(append([]byte(nil), v4...), 0x04, 0x00, 0x02, 'h', 'i') // a TLV after the addresses

	for _, tc := range []struct {
		name, in, want string // want "" means the peer's own address
		err            bool
	}{
		{name: "v1 tcp4", in: "PROXY TCP4 203.0.113.7 10.0.0.2 12345 443\r\n", want: "203.0.113.7:12345"},
		{name: "v1 tcp6", in: "PROXY TCP6 2001:db8::7 2001:db8::1 40000 443\r\n", want: "[2001:db8::7]:40000"},
		{name: "v1 unknown", in: "PROXY UNKNOWN\r\n"},
		{name: "v2 tcp4", in: v2Header(1, 0x11, v4), want: "203.0.113.7:12345"},
		{name: "v2 tcp4 with tlv", in: v2Header(1, 0x11, tlv), want: "203.0.113.7:12345"},
		{name: "v2 tcp6", in: v2Header(1, 0x21, v6), want: "[2001:db8::7]:40000"},
		{name: "v2 local", in: v2Header(0, 0x00, nil)},
		{name: "no header", in: "GET / HTTP/1.1\r\nHost: x\r\n\r\n", err: true},
		{name: "v1 family mismatch", in: "PROXY TCP4 2001:db8::7 10.0.0.2 1 2\r\n", err: true},
		{name: "v1 garbage", in: "PROXY TCP4 nope\r\n", err: true},
		{name: "v1 endless", in: "PROXY TCP4 " + strings.Repeat("1", 200), err: true},
		{name: "v2 short", in: v2Header(1, 0x11, v4[:6]), err: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bufio.NewReader(strings.NewReader(tc.in + "rest"))
			addr, err := readProxyHeader(r)
			if tc.err {
				if err == nil {
					t.Fatalf("accepted, address %v", addr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if addr != nil {
				got = addr.String()
			}
			if got != tc.want {
				t.Errorf("address %q, want %q", got, tc.want)
			}
			if rest, _ := io.ReadAll(r); string(rest) != "rest" {
				t.Errorf("payload after the header %q", rest)
			}
		})
	}
}

// Through a listener: trusted peers must send the header, others are
// served as they are.
func TestProxyListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	trusted := true
	pl := proxyListener{Listener: ln, trusted: func(netip.Addr) bool { return trusted }}

	exchange := func(send string) (remote, payload string, err error) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		go func() {
			c.Write([]byte(send))
			c.(*net.TCPConn).CloseWrite() // a short send ends instead of waiting for more
		}()
		sc, err := pl.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		remote = sc.RemoteAddr().String()
		buf := make([]byte, 5)
		_, err = io.ReadFull(sc, buf)
		return remote, string(buf), err
	}

	remote, payload, err := exchange("PROXY TCP4 198.51.100.9 10.0.0.2 5555 80\r\nhello")
	if err != nil || remote != "198.51.100.9:5555" || payload != "hello" {
		t.Errorf("trusted with header: %s %q %v", remote, payload, err)
	}
	if _, _, err := exchange("hello"); err == nil {
		t.Error("a trusted peer without the header was served")
	}
	trusted = false
	remote, payload, err = exchange("hello")
	if err != nil || !strings.HasPrefix(remote, "127.0.0.1:") || payload != "hello" {
		t.Errorf("untrusted peer: %s %q %v", remote, payload, err)
	}
}
