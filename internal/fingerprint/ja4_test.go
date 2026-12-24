package fingerprint

import (
	"encoding/binary"
	"strings"
	"testing"
)

// buildClientHello assembles a raw TLS record containing a ClientHello.
func buildClientHello(ciphers []uint16, exts map[uint16][]byte, extOrder []uint16) []byte {
	u16 := func(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }
	var body []byte
	body = append(body, u16(0x0303)...)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	body = append(body, u16(uint16(2*len(ciphers)))...)
	for _, c := range ciphers {
		body = append(body, u16(c)...)
	}
	body = append(body, 1, 0) // compression: null
	var ext []byte
	for _, id := range extOrder {
		ext = append(ext, u16(id)...)
		ext = append(ext, u16(uint16(len(exts[id])))...)
		ext = append(ext, exts[id]...)
	}
	body = append(body, u16(uint16(len(ext)))...)
	body = append(body, ext...)

	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{22, 3, 1, 0, 0}
	binary.BigEndian.PutUint16(rec[3:], uint16(len(hs)))
	return append(rec, hs...)
}

// specHello reproduces the example from the JA4 technical documentation.
func specHello() []byte {
	ciphers := []uint16{0x1a1a, // GREASE
		0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
		0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	sni := []byte{0, 14, 0, 0, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'}
	alpn := []byte{0, 12, 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	versions := []byte{6, 0x3a, 0x3a, 0x03, 0x04, 0x03, 0x03}
	sigs := []byte{0, 16, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01}
	exts := map[uint16][]byte{
		0x0a0a: nil, 0x0000: sni, 0x0010: alpn, 0x002b: versions, 0x000d: sigs,
		0x0005: {1, 0, 0, 0, 0}, 0x000a: {0, 2, 0, 0x1d}, 0x000b: {1, 0}, 0x0012: nil,
		0x0015: {0}, 0x0017: nil, 0x001b: {2, 0, 2}, 0x0023: nil, 0x002d: {1, 1},
		0x0033: {0, 0}, 0x4469: {0, 3, 2, 'h', '2'}, 0xff01: {0},
	}
	order := []uint16{0x0a0a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010,
		0x0005, 0x000d, 0x0012, 0x0033, 0x002d, 0x002b, 0x001b, 0x4469, 0x0015}
	return buildClientHello(ciphers, exts, order)
}

func TestJA4SpecExample(t *testing.T) {
	var c Capture
	raw := specHello()
	// Feed byte by byte to exercise reassembly.
	for i := range raw {
		c.Feed(raw[i : i+1])
	}
	if !c.Done() || c.Hello == nil {
		t.Fatal("capture did not complete")
	}
	if got, want := JA4(c.Hello), "t13d1516h2_8daaf6152771_e5627efa2ab1"; got != want {
		t.Fatalf("JA4 = %s, want %s", got, want)
	}
	if c.Hello.ServerName != "example.com" {
		t.Errorf("SNI = %q", c.Hello.ServerName)
	}
	if !c.Hello.HasGREASE() {
		t.Error("expected GREASE")
	}
}

func TestCaptureSkipsLeadingAlerts(t *testing.T) {
	var c Capture
	c.Feed([]byte{21, 3, 1, 0, 2, 1, 0x5a}) // warning alert, as a decoy
	c.Feed([]byte{21, 3, 1, 0, 2, 1, 0x5a})
	c.Feed(specHello())
	if c.Hello == nil || JA4(c.Hello) != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatal("hello after alerts was not captured")
	}
}

// Regression: a warning alert between two fragments of the ClientHello
// (which crypto/tls accepts) must not hide the fingerprint.
func TestCaptureAlertBetweenFragments(t *testing.T) {
	raw := specHello()
	hs := raw[5:] // handshake message without the record header
	record := func(b []byte) []byte {
		return append([]byte{22, 3, 1, byte(len(b) >> 8), byte(len(b))}, b...)
	}
	var stream []byte
	stream = append(stream, record(hs[:40])...)
	stream = append(stream, 21, 3, 1, 0, 2, 1, 0x70) // warning: unrecognized_name
	stream = append(stream, record(hs[40:])...)
	var c Capture
	c.Feed(stream)
	if c.Hello == nil || JA4(c.Hello) != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatal("hello split around an alert was not captured")
	}
}

func TestCaptureNonTLS(t *testing.T) {
	var c Capture
	c.Feed([]byte("GET / HTTP/1.1\r\n"))
	if !c.Done() || c.Hello != nil {
		t.Fatal("plain HTTP should finish without a hello")
	}
}

func TestALPNCode(t *testing.T) {
	cases := map[string]string{"h2": "h2", "http/1.1": "h1", "": "00", "\xab\xcd": "ad"}
	for in, want := range cases {
		var alpn []string
		if in != "" {
			alpn = []string{in}
		}
		if got := alpnCode(alpn); got != want {
			t.Errorf("alpnCode(%q) = %q, want %q", in, got, want)
		}
	}
}

// What stays of a JA4: one browser resumes its TLS session, opens a
// WebSocket, and takes up HTTP/3.
func TestStable(t *testing.T) {
	for _, c := range []struct{ name, ja4, want string }{
		{"chrome", "t13d1517h2_8daaf6152771_cb7bf5808d99", "t1315_8daaf6152771"},
		{"chrome, resumed", "t13d1518h2_8daaf6152771_e2d80978ab2e", "t1315_8daaf6152771"},
		{"chrome, a websocket", "t13d1517h1_8daaf6152771_c4a234726a38", "t1315_8daaf6152771"},
		{"firefox", "t13d1517h2_8daaf6152771_3cbfd9057e0d", "t1315_8daaf6152771"},
		{"firefox, a websocket", "t13d1516h1_8daaf6152771_e6d2851837fd", "t1315_8daaf6152771"},
		{"chrome over quic", "q13d0313h3_55b375c5d22e_b0954bf1abdf", "q1303_55b375c5d22e"},
		{"curl", "t13i2011h1_2b729b4bf6f3_36bf25f296df", "t1320_2b729b4bf6f3"},
		{"none", "", ""},
		{"another form", "771,4865-4866,0-23,29,0", "771,4865-4866,0-23,29,0"},
	} {
		if got := Stable(c.ja4); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if got := OverQUIC(c.ja4); got != strings.HasPrefix(c.name, "chrome over quic") {
			t.Errorf("%s: over QUIC %v", c.name, got)
		}
	}
}

// One browser over one transport, whatever the connection; not a script that
// only offers its cipher suites.
func TestSoftware(t *testing.T) {
	const (
		ja4    = "t13d1517h2_8daaf6152771_cb7bf5808d99"
		chrome = "t13d1517h2_002f_0005,001b,44cd_0403,0804"
	)
	same := Software(ja4, chrome, true)
	for name, got := range map[string]string{
		"resumed":     Software("t13d1518h2_8daaf6152771_e2d80978ab2e", "t13d1518h2_002f_0005,001b,0029,44cd_0403,0804", true),
		"a websocket": Software("t13d1517h1_8daaf6152771_c4a234726a38", "t13d1517h1_002f_0005,001b,0029_0403,0804", true),
	} {
		if got != same {
			t.Errorf("%s: %q, want %q", name, got, same)
		}
	}
	for name, got := range map[string]string{
		"other signature algorithms": Software(ja4, "t13d1517h2_002f_0005,001b,44cd_0804,0403", true),
		"no GREASE":                  Software(ja4, chrome, false),
		"a record size limit":        Software(ja4, "t13d1517h2_002f_0005,001b,001c,44cd_0403,0804", true),
		"no signature algorithms":    Software(ja4, "t13d1517h2_002f_0005,001b,44cd", true),
	} {
		if got == same {
			t.Errorf("%s: the same software", name)
		}
	}
	// Firefox, as tempeh read it: a page load, and its WebSocket resuming the session.
	page := Software("t13d1517h2_8daaf6152771_3cbfd9057e0d", "t13d1517h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,001c,0022,0023,002b,002d,0033,fe0d,ff01_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201", false)
	socket := Software("t13d1516h1_8daaf6152771_e6d2851837fd", "t13d1516h1_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001c,0022,0029,002b,002d,0033,fe0d,ff01_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201", false)
	if page != socket {
		t.Errorf("firefox: %q, its websocket %q", page, socket)
	}
	if got := Software(ja4, "", false); got != Stable(ja4) {
		t.Errorf("the JA4 alone: %q", got)
	}
}
