package fingerprint

import (
	"bufio"
	"bytes"
	"net/http"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var ja4Shape = regexp.MustCompile(`^t(13|12|11|10|s3|s2|d1|d2|d3|00)[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// FuzzParseClientHello: any handshake message a client sends is parsed
// without a panic, and what parses has a well-formed JA4.
func FuzzParseClientHello(f *testing.F) {
	f.Add(specHello()[5:])
	f.Add(buildClientHello(nil, nil, nil)[5:])
	f.Add([]byte{1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, msg []byte) {
		h, err := ParseClientHello(msg)
		if err != nil {
			return
		}
		if ja4 := JA4(h); !ja4Shape.MatchString(ja4) {
			t.Fatalf("malformed JA4 %q", ja4)
		}
	})
}

// FuzzCapture: the bytes of a connection give the same ClientHello however
// the reads split them, and Capture never holds more than maxCapture.
func FuzzCapture(f *testing.F) {
	hello := specHello()
	f.Add(hello, uint16(1))
	f.Add(append([]byte{21, 3, 1, 0, 2, 1, 0x5a}, hello...), uint16(7))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"), uint16(3))
	f.Fuzz(func(t *testing.T, stream []byte, step uint16) {
		if len(stream) > maxCapture {
			return // one read past the bound gives up early; a TLS read is far smaller
		}
		var whole Capture
		whole.Feed(stream)

		var parts Capture
		n := int(step%512) + 1
		for i := 0; i < len(stream) && !parts.Done(); i += n {
			parts.Feed(stream[i:min(i+n, len(stream))])
			if len(parts.buf) > maxCapture {
				t.Fatalf("holds %d bytes", len(parts.buf))
			}
		}
		a, b := "", ""
		if whole.Hello != nil {
			a = JA4(whole.Hello)
		}
		if parts.Hello != nil {
			b = JA4(parts.Hello)
		}
		if a != b {
			t.Fatalf("in one read %q, in reads of %d bytes %q", a, n, b)
		}
	})
}

// FuzzH2Capture: the first frames of an HTTP/2 connection give the same
// fingerprint however the reads split them, and the capture holds no more
// than maxCapture.
func FuzzH2Capture(f *testing.F) {
	f.Add(chromeH2(), uint16(1))
	f.Add(chromeH2()[:40], uint16(5))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"), uint16(3))
	f.Fuzz(func(t *testing.T, stream []byte, step uint16) {
		if len(stream) > maxCapture {
			return
		}
		var whole H2Capture
		whole.Feed(stream)
		var parts H2Capture
		n := int(step%512) + 1
		for i := 0; i < len(stream) && !parts.Done(); i += n {
			parts.Feed(stream[i:min(i+n, len(stream))])
			if len(parts.buf)+len(parts.block) > maxCapture {
				t.Fatalf("holds %d bytes", len(parts.buf)+len(parts.block))
			}
		}
		a, b := "", ""
		if whole.H2 != nil {
			a = whole.H2.Fingerprint() + " " + strings.Join(whole.H2.Headers, ",")
		}
		if parts.H2 != nil {
			b = parts.H2.Fingerprint() + " " + strings.Join(parts.H2.Headers, ",")
		}
		if a != b {
			t.Fatalf("in one read %q, in reads of %d bytes %q", a, n, b)
		}
	})
}

// FuzzParseSYN: any saved SYN parses without a panic into sane values.
func FuzzParseSYN(f *testing.F) {
	f.Add(syn(52, 64240, cat(mss1460, sackOK, ts, []byte{1, 3, 3, 7})...))
	f.Add(syn(113, 64240, cat(mss1460, []byte{1, 3, 3, 8, 1, 1}, sackOK)...))
	f.Add(syn(250, 1024))
	v6 := make([]byte, 60)
	v6[0], v6[6], v6[7], v6[52], v6[53] = 0x60, 6, 61, 5<<4, 0x02
	f.Add(v6)
	f.Fuzz(func(t *testing.T, b []byte) {
		s := ParseSYN(b)
		if s == nil {
			return
		}
		switch s.InitialTTL {
		case 32, 64, 128, 255:
		default:
			t.Fatalf("initial TTL %d", s.InitialTTL)
		}
		if len(s.Options) > 40 || s.MSS > 0xffff || s.WScale > 0xff || s.Window > 0xffff {
			t.Fatalf("out of range: %+v", s)
		}
		_ = s.Fingerprint()
		_ = s.OS()
	})
}

// FuzzH1Capture: the header names tempeh reads from a request head are
// the ones net/http reads, in the order sent. A name net/http sees that
// tempeh doesn't, or the other way round, would put a header order in the
// rules that the request did not have.
func FuzzH1Capture(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: b\r\nAccept: */*\r\n\r\n"))
	f.Add([]byte("\r\nPOST /x HTTP/1.0\r\nhost: a\r\nX: 1\r\n 2\r\nContent-Length: 0\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost : a\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var c H1Capture
		c.Feed(data)
		// However the client cuts its writes, the capture reads the same.
		var slow H1Capture
		for i := 0; i < len(data) && !slow.Done(); i++ {
			slow.Feed(data[i : i+1])
		}
		if (c.H1 == nil) != (slow.H1 == nil) || c.H1 != nil && !slices.Equal(c.H1.Names, slow.H1.Names) {
			t.Fatalf("whole %v, byte by byte %v: %q", c.H1, slow.H1, data)
		}
		if c.H1 == nil {
			return
		}
		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(data)))
		if err != nil {
			return // refused: what tempeh read never reaches a rule
		}
		for k := range req.Header {
			if !token(k) {
				return // the server refuses a name that is no token (400)
			}
		}
		seen := map[string]bool{}
		for _, n := range c.H1.Names {
			k := textproto.CanonicalMIMEHeaderKey(n)
			seen[k] = true
			if _, ok := req.Header[k]; !ok && k != "Host" && len(n) < 64 {
				t.Fatalf("tempeh read %q, net/http did not: %q", n, data)
			}
		}
		for k := range req.Header {
			if !seen[k] && len(c.H1.Names) < maxH1Names {
				t.Fatalf("net/http read %q, tempeh did not: %q", k, data)
			}
		}
	})
}
