// Package fingerprint extracts client fingerprints from raw protocol bytes.
//
// TLS fingerprinting works on the ClientHello, the first message a client
// sends when opening a TLS connection. Its cipher list, extension list and
// ordering differ between TLS libraries (Chrome's BoringSSL, Firefox's NSS,
// Python's OpenSSL, Go's crypto/tls, ...), so it identifies the software
// behind a request regardless of what its User-Agent header claims.
package fingerprint

import (
	"encoding/binary"
	"errors"
)

// TLS extension IDs we care about.
const (
	extServerName          = 0x0000
	extSupportedGroups     = 0x000a
	extSignatureAlgorithms = 0x000d
	extALPN                = 0x0010
	extSupportedVersions   = 0x002b
)

// ClientHello holds the parsed fields of a TLS ClientHello that matter for
// fingerprinting. Lists keep the order the client sent them in and include
// GREASE values; consumers decide whether to filter them.
type ClientHello struct {
	// QUIC: the hello came in a QUIC Initial (JA4 starts with q).
	QUIC              bool
	LegacyVersion     uint16
	CipherSuites      []uint16
	Extensions        []uint16
	ServerName        string
	ALPN              []string
	SupportedVersions []uint16
	SignatureAlgs     []uint16
	// Groups are the key exchange groups it supports (supported_groups):
	// x25519, X25519MLKEM768, ...
	Groups []uint16
}

var errShort = errors.New("clienthello: truncated")

// IsGREASE reports whether v is a GREASE value (RFC 8701). Browsers inject
// these random reserved values to keep servers tolerant of unknown values;
// most non-browser TLS stacks never send them.
func IsGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// HasGREASE reports whether the client sent any GREASE cipher or extension.
func (h *ClientHello) HasGREASE() bool {
	for _, c := range h.CipherSuites {
		if IsGREASE(c) {
			return true
		}
	}
	for _, e := range h.Extensions {
		if IsGREASE(e) {
			return true
		}
	}
	return false
}

// ParseClientHello parses a handshake message (starting with the 4-byte
// handshake header, without the TLS record header).
func ParseClientHello(msg []byte) (*ClientHello, error) {
	r := reader(msg)
	typ, ok := r.u8()
	if !ok || typ != 1 {
		return nil, errors.New("clienthello: not a ClientHello")
	}
	length, ok := r.u24()
	if !ok || int(length) > len(r) {
		return nil, errShort
	}
	r = r[:length]

	h := &ClientHello{}
	if h.LegacyVersion, ok = r.u16(); !ok {
		return nil, errShort
	}
	if !r.skip(32) { // random
		return nil, errShort
	}
	if _, ok = r.vec8(); !ok { // session id
		return nil, errShort
	}
	ciphers, ok := r.vec16()
	if !ok {
		return nil, errShort
	}
	for len(ciphers) >= 2 {
		c, _ := ciphers.u16()
		h.CipherSuites = append(h.CipherSuites, c)
	}
	if _, ok = r.vec8(); !ok { // compression methods
		return nil, errShort
	}
	if len(r) == 0 { // no extensions (very old clients)
		return h, nil
	}
	exts, ok := r.vec16()
	if !ok {
		return nil, errShort
	}
	for len(exts) > 0 {
		typ, ok1 := exts.u16()
		data, ok2 := exts.vec16()
		if !ok1 || !ok2 {
			return nil, errShort
		}
		h.Extensions = append(h.Extensions, typ)
		switch typ {
		case extServerName:
			h.ServerName = parseSNI(data)
		case extALPN:
			h.ALPN = parseALPN(data)
		case extSupportedVersions:
			list, _ := data.vec8()
			for len(list) >= 2 {
				v, _ := list.u16()
				h.SupportedVersions = append(h.SupportedVersions, v)
			}
		case extSupportedGroups:
			list, _ := data.vec16()
			for len(list) >= 2 && len(h.Groups) < maxGroups {
				v, _ := list.u16()
				h.Groups = append(h.Groups, v)
			}
		case extSignatureAlgorithms:
			list, _ := data.vec16()
			for len(list) >= 2 {
				v, _ := list.u16()
				h.SignatureAlgs = append(h.SignatureAlgs, v)
			}
		}
	}
	return h, nil
}

func parseSNI(data reader) string {
	list, ok := data.vec16()
	if !ok {
		return ""
	}
	for len(list) > 0 {
		typ, ok1 := list.u8()
		name, ok2 := list.vec16()
		if !ok1 || !ok2 {
			return ""
		}
		if typ == 0 { // host_name
			return string(name)
		}
	}
	return ""
}

func parseALPN(data reader) []string {
	list, ok := data.vec16()
	if !ok {
		return nil
	}
	var out []string
	for len(list) > 0 {
		p, ok := list.vec8()
		if !ok {
			break
		}
		out = append(out, string(p))
	}
	return out
}

// reader is a tiny cursor over a byte slice. Each method consumes bytes and
// returns ok=false instead of panicking when the input is too short.
type reader []byte

func (r *reader) u8() (uint8, bool) {
	if len(*r) < 1 {
		return 0, false
	}
	v := (*r)[0]
	*r = (*r)[1:]
	return v, true
}

func (r *reader) u16() (uint16, bool) {
	if len(*r) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(*r)
	*r = (*r)[2:]
	return v, true
}

func (r *reader) u24() (uint32, bool) {
	if len(*r) < 3 {
		return 0, false
	}
	v := uint32((*r)[0])<<16 | uint32((*r)[1])<<8 | uint32((*r)[2])
	*r = (*r)[3:]
	return v, true
}

func (r *reader) skip(n int) bool {
	if len(*r) < n {
		return false
	}
	*r = (*r)[n:]
	return true
}

func (r *reader) vec8() (reader, bool) {
	n, ok := r.u8()
	if !ok || len(*r) < int(n) {
		return nil, false
	}
	v := (*r)[:n]
	*r = (*r)[n:]
	return v, true
}

func (r *reader) vec16() (reader, bool) {
	n, ok := r.u16()
	if !ok || len(*r) < int(n) {
		return nil, false
	}
	v := (*r)[:n]
	*r = (*r)[n:]
	return v, true
}

// Capture incrementally reassembles a ClientHello from the raw bytes read off
// a connection. Feed it every chunk read until Done returns true.
type Capture struct {
	buf   []byte
	hs    []byte
	done  bool
	Hello *ClientHello
}

// maxCapture bounds memory per connection; real ClientHellos (even with
// post-quantum key shares) are a few KB.
const maxCapture = 64 << 10

// Done reports whether capturing finished (successfully or not).
func (c *Capture) Done() bool { return c.done }

// Feed appends bytes read from the connection.
func (c *Capture) Feed(p []byte) {
	if c.done {
		return
	}
	c.buf = append(c.buf, p...)
	if len(c.buf) > maxCapture {
		c.finish()
		return
	}
	// Consume complete TLS records; a ClientHello may span several.
	for len(c.buf) >= 5 {
		n := int(binary.BigEndian.Uint16(c.buf[3:5]))
		if c.buf[0] == 21 && n == 2 {
			// crypto/tls ignores warning alerts until the handshake is
			// done, including between fragments of the ClientHello; skip
			// them too, or a client could send one to hide its hello.
			if len(c.buf) < 7 {
				return
			}
			c.buf = c.buf[7:]
			continue
		}
		if c.buf[0] != 22 { // not a handshake record: not TLS, or done
			c.finish()
			return
		}
		if len(c.buf) < 5+n {
			return
		}
		c.hs = append(c.hs, c.buf[5:5+n]...)
		c.buf = c.buf[5+n:]
		if len(c.hs) >= 4 {
			need := 4 + (int(c.hs[1])<<16 | int(c.hs[2])<<8 | int(c.hs[3]))
			if len(c.hs) >= need {
				c.Hello, _ = ParseClientHello(c.hs[:need])
				c.finish()
				return
			}
		}
	}
}

func (c *Capture) finish() {
	c.done = true
	c.buf, c.hs = nil, nil
}
