package fingerprint

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func h2Frame(typ, flags byte, stream uint32, payload []byte) []byte {
	f := []byte{byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)), typ, flags, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(f[5:], stream)
	return append(f, payload...)
}

func h2Block(fields ...string) []byte {
	var b bytes.Buffer
	e := hpack.NewEncoder(&b)
	for i := 0; i+1 < len(fields); i += 2 {
		e.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
	}
	return b.Bytes()
}

func settingsFrame(kv ...uint32) []byte {
	var p []byte
	for i := 0; i+1 < len(kv); i += 2 {
		p = binary.BigEndian.AppendUint16(p, uint16(kv[i]))
		p = binary.BigEndian.AppendUint32(p, kv[i+1])
	}
	return h2Frame(h2Settings, 0, 0, p)
}

// chromeH2 is the start of a connection the way Chrome opens it: its
// settings, a window update, then a request whose HEADERS frame carries a
// priority.
func chromeH2() []byte {
	s := []byte(h2Preface)
	s = append(s, settingsFrame(1, 65536, 2, 0, 4, 6291456, 6, 262144)...)
	s = append(s, h2Frame(h2WindowUpdate, 0, 0, binary.BigEndian.AppendUint32(nil, 15663105))...)
	block := h2Block(":method", "GET", ":authority", "example.com", ":scheme", "https", ":path", "/",
		"sec-ch-ua", `"Chromium";v="130"`, "user-agent", "Mozilla/5.0", "accept", "*/*")
	prio := append([]byte{0x80, 0, 0, 0}, 255) // exclusive, on stream 0, weight 256
	return append(s, h2Frame(h2Headers, flagEndHeaders|flagPriority, 1, append(prio, block...))...)
}

const chromeFP = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"

func TestH2Chrome(t *testing.T) {
	raw := chromeH2()
	for _, step := range []int{len(raw), 1, 7} {
		var c H2Capture
		for i := 0; i < len(raw); i += step {
			c.Feed(raw[i:min(i+step, len(raw))])
		}
		if !c.Done() || c.H2 == nil {
			t.Fatalf("reads of %d: not captured", step)
		}
		if got := c.H2.Fingerprint(); got != chromeFP {
			t.Fatalf("reads of %d: %s, want %s", step, got, chromeFP)
		}
		if want := []string{"sec-ch-ua", "user-agent", "accept"}; !slices.Equal(c.H2.Headers, want) {
			t.Fatalf("headers %q, want %q", c.H2.Headers, want)
		}
	}
}

// Firefox used to set up a priority tree with PRIORITY frames; the
// fingerprint lists them, weights as 1 to 256.
func TestH2PrioritiesPaddingContinuation(t *testing.T) {
	s := []byte(h2Preface)
	s = append(s, settingsFrame(1, 65536, 4, 131072, 5, 16384)...)
	s = append(s, h2Frame(h2Settings, flagAck, 0, nil)...) // an ACK is not the client's settings
	s = append(s, h2Frame(h2WindowUpdate, 0, 0, binary.BigEndian.AppendUint32(nil, 12517377))...)
	s = append(s, h2Frame(h2Priority, 0, 3, []byte{0, 0, 0, 0, 200})...)
	s = append(s, h2Frame(h2Priority, 0, 7, []byte{0x80, 0, 0, 3, 0})...)
	block := h2Block(":method", "GET", ":path", "/", ":authority", "example.com", ":scheme", "https", "user-agent", "x")
	padded := append(append([]byte{3}, block[:5]...), 0, 0, 0) // three bytes of padding
	s = append(s, h2Frame(h2Headers, flagPadded, 13, padded)...)
	s = append(s, h2Frame(h2Continuation, flagEndHeaders, 13, block[5:])...)
	var c H2Capture
	c.Feed(s)
	if c.H2 == nil {
		t.Fatal("not captured")
	}
	if got, want := c.H2.Fingerprint(), "1:65536;4:131072;5:16384|12517377|3:0:0:201,7:1:3:1|m,p,a,s"; got != want {
		t.Fatalf("%s, want %s", got, want)
	}
}

func TestH2NotCaptured(t *testing.T) {
	for name, s := range map[string][]byte{
		"http/1.1":                []byte("GET / HTTP/1.1\r\n\r\n"),
		"block interrupted":       append(append([]byte(h2Preface), h2Frame(h2Headers, 0, 1, h2Block(":method", "GET")[:1])...), settingsFrame()...),
		"settings on a stream":    append([]byte(h2Preface), h2Frame(h2Settings, 0, 1, nil)...),
		"padding past the frame":  append([]byte(h2Preface), h2Frame(h2Headers, flagPadded|flagEndHeaders, 1, []byte{9, 0})...),
		"not hpack":               append([]byte(h2Preface), h2Frame(h2Headers, flagEndHeaders, 1, []byte{0xff, 0xff, 0xff, 0xff})...),
		"settings of odd lengths": append([]byte(h2Preface), h2Frame(h2Settings, 0, 0, []byte{0, 1, 0})...),
	} {
		var c H2Capture
		c.Feed(s)
		if !c.Done() || c.H2 != nil {
			t.Errorf("%s: done %v, %+v", name, c.Done(), c.H2)
		}
	}
}
