package fingerprint

import (
	"encoding/binary"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

// H2 is what the first frames of a client's HTTP/2 connection say about
// its HTTP/2 stack: the settings it asks for and their order, how much
// it opens the connection's window, the priorities it sets up and the
// order of the pseudo-headers and headers of its first request. Browsers
// and libraries each have their own; a script that copies a browser's TLS
// handshake (curl-impersonate, uTLS) still has to copy these.
type H2 struct {
	Settings     []H2Setting  // of the first SETTINGS frame, in order
	WindowUpdate uint32       // the first WINDOW_UPDATE on the connection; 0 if none came before the first request
	Priorities   []H2Priority // PRIORITY frames before the first request
	PseudoOrder  string       // "m,a,s,p": the first letters of the first request's pseudo-headers
	Headers      []string     // the first request's header names, lowercase, in order (at most maxH2Headers)
}

// H2Setting is one setting of a SETTINGS frame.
type H2Setting struct {
	ID    uint16
	Value uint32
}

// H2Priority is a PRIORITY frame. Weight is the frame's weight byte plus
// one (1 to 256), as the Akamai fingerprint writes it.
type H2Priority struct {
	Stream    uint32
	Exclusive bool
	DependsOn uint32
	Weight    int
}

// Fingerprint is the connection in the format of Akamai's HTTP/2
// fingerprint (Black Hat EU 2017): settings | window update | priorities |
// pseudo-header order, e.g. "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p".
func (h *H2) Fingerprint() string {
	var b strings.Builder
	for i, s := range h.Settings {
		if i > 0 {
			b.WriteByte(';')
		}
		b.WriteString(strconv.Itoa(int(s.ID)) + ":" + strconv.FormatUint(uint64(s.Value), 10))
	}
	b.WriteString("|" + strconv.FormatUint(uint64(h.WindowUpdate), 10) + "|")
	if len(h.Priorities) == 0 {
		b.WriteByte('0')
	}
	for i, p := range h.Priorities {
		if i > 0 {
			b.WriteByte(',')
		}
		excl := "0"
		if p.Exclusive {
			excl = "1"
		}
		b.WriteString(strconv.FormatUint(uint64(p.Stream), 10) + ":" + excl + ":" +
			strconv.FormatUint(uint64(p.DependsOn), 10) + ":" + strconv.Itoa(p.Weight))
	}
	b.WriteString("|" + h.PseudoOrder)
	return b.String()
}

// HTTP/2 frame types and flags (RFC 9113).
const (
	h2Headers      = 0x1
	h2Priority     = 0x2
	h2Settings     = 0x4
	h2WindowUpdate = 0x8
	h2Continuation = 0x9

	flagAck        = 0x1
	flagEndHeaders = 0x4
	flagPadded     = 0x8
	flagPriority   = 0x20
)

const (
	h2Preface       = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	maxH2Headers    = 64 // header names kept
	maxH2Settings   = 32
	maxH2Priorities = 32
	// The server's SETTINGS_HEADER_TABLE_SIZE, which the client's first
	// header block is encoded for: Go's default, which tempeh does not change.
	h2TableSize = 4096
)

// H2Capture reads the first frames a client sends on an HTTP/2
// connection, up to and including the header block of its first request.
// Feed it every chunk read from the connection (after TLS) until Done.
// It only watches: whatever it cannot read, the connection still goes to
// the HTTP/2 server, which decides what is a protocol error.
type H2Capture struct {
	buf       []byte
	preface   bool
	settings  bool // the first SETTINGS frame was read
	block     []byte
	inHeaders uint32 // the stream whose header block continues, or 0
	h         H2
	done      bool
	H2        *H2 // set once the first request's header block was read
}

// Done reports whether capturing finished (successfully or not).
func (c *H2Capture) Done() bool { return c.done }

// Feed appends bytes read from the connection.
func (c *H2Capture) Feed(p []byte) {
	if c.done {
		return
	}
	c.buf = append(c.buf, p...)
	if len(c.buf)+len(c.block) > maxCapture {
		c.finish()
		return
	}
	if !c.preface {
		n := min(len(c.buf), len(h2Preface))
		if string(c.buf[:n]) != h2Preface[:n] {
			c.finish() // not HTTP/2
			return
		}
		if n < len(h2Preface) {
			return
		}
		c.buf, c.preface = c.buf[len(h2Preface):], true
	}
	for !c.done && len(c.buf) >= 9 {
		n := int(c.buf[0])<<16 | int(c.buf[1])<<8 | int(c.buf[2])
		if len(c.buf) < 9+n {
			return
		}
		typ, flags := c.buf[3], c.buf[4]
		stream := binary.BigEndian.Uint32(c.buf[5:9]) & 0x7fffffff
		payload := c.buf[9 : 9+n]
		c.buf = c.buf[9+n:]
		c.frame(typ, flags, stream, payload) // may finish, which drops buf
	}
}

func (c *H2Capture) frame(typ, flags byte, stream uint32, p []byte) {
	if c.inHeaders != 0 && (typ != h2Continuation || stream != c.inHeaders) {
		c.finish() // a header block must continue at once (RFC 9113 6.10)
		return
	}
	switch typ {
	case h2Settings:
		if flags&flagAck != 0 || c.settings {
			return
		}
		c.settings = true
		if stream != 0 || len(p)%6 != 0 {
			c.finish()
			return
		}
		for ; len(p) >= 6 && len(c.h.Settings) < maxH2Settings; p = p[6:] {
			c.h.Settings = append(c.h.Settings, H2Setting{ID: binary.BigEndian.Uint16(p), Value: binary.BigEndian.Uint32(p[2:])})
		}
	case h2WindowUpdate:
		if stream == 0 && len(p) == 4 && c.h.WindowUpdate == 0 {
			c.h.WindowUpdate = binary.BigEndian.Uint32(p) & 0x7fffffff
		}
	case h2Priority:
		if len(p) == 5 && len(c.h.Priorities) < maxH2Priorities {
			dep := binary.BigEndian.Uint32(p)
			c.h.Priorities = append(c.h.Priorities, H2Priority{Stream: stream, Exclusive: dep>>31 == 1,
				DependsOn: dep & 0x7fffffff, Weight: int(p[4]) + 1})
		}
	case h2Headers:
		if flags&flagPadded != 0 {
			if len(p) < 1 || int(p[0]) > len(p)-1 {
				c.finish()
				return
			}
			p = p[1 : len(p)-int(p[0])]
		}
		if flags&flagPriority != 0 {
			if len(p) < 5 {
				c.finish()
				return
			}
			p = p[5:]
		}
		c.headerBlock(flags, stream, p)
	case h2Continuation:
		if c.inHeaders != 0 {
			c.headerBlock(flags, stream, p)
		}
	}
}

func (c *H2Capture) headerBlock(flags byte, stream uint32, p []byte) {
	c.block = append(c.block, p...)
	if flags&flagEndHeaders == 0 {
		c.inHeaders = max(stream, 1)
		return
	}
	d := hpack.NewDecoder(h2TableSize, nil)
	d.SetMaxStringLength(maxCapture)
	fields, err := d.DecodeFull(c.block)
	if err == nil {
		var pseudo []string
		for _, f := range fields {
			switch {
			case strings.HasPrefix(f.Name, ":") && len(f.Name) > 1:
				pseudo = append(pseudo, f.Name[1:2])
			case len(c.h.Headers) < maxH2Headers:
				c.h.Headers = append(c.h.Headers, strings.ToLower(f.Name))
			}
		}
		c.h.PseudoOrder = strings.Join(pseudo, ",")
		h := c.h
		c.H2 = &h
	}
	c.finish()
}

func (c *H2Capture) finish() {
	c.done = true
	c.buf, c.block = nil, nil
}
