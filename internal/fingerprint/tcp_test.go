package fingerprint

import "testing"

// syn builds an IPv4 SYN with the given TTL, window and TCP options.
func syn(ttl byte, window int, opts ...byte) []byte {
	for len(opts)%4 != 0 {
		opts = append(opts, 0)
	}
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, ttl, 6
	tcp := make([]byte, 20, 20+len(opts))
	tcp[12] = byte((20+len(opts))/4) << 4
	tcp[13] = 0x02
	tcp[14], tcp[15] = byte(window>>8), byte(window)
	return append(ip, append(tcp, opts...)...)
}

var (
	mss1460 = []byte{2, 4, 0x05, 0xb4}
	sackOK  = []byte{4, 2}
	ts      = []byte{8, 10, 0, 0, 0, 1, 0, 0, 0, 0}
)

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestParseSYN(t *testing.T) {
	cases := []struct {
		name, fp, os string
		b            []byte
	}{
		{"linux", "64_64240_2-4-8-1-3_1460_7", "linux",
			syn(52, 64240, cat(mss1460, sackOK, ts, []byte{1, 3, 3, 7})...)},
		{"windows", "128_64240_2-1-3-1-1-4_1460_8", "windows",
			syn(113, 64240, cat(mss1460, []byte{1, 3, 3, 8, 1, 1}, sackOK)...)},
		{"macos", "64_65535_2-1-3-1-1-8-4-0_1460_6", "darwin",
			syn(57, 65535, cat(mss1460, []byte{1, 3, 3, 6, 1, 1}, ts, sackOK, []byte{0})...)},
		{"windows options, linux ttl", "64_64240_2-1-3-1-1-4_1460_8", "",
			syn(60, 64240, cat(mss1460, []byte{1, 3, 3, 8, 1, 1}, sackOK)...)},
		{"no options", "255_1024___", "", syn(250, 1024)},
	}
	for _, c := range cases {
		s := ParseSYN(c.b)
		if s == nil {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if s.Fingerprint() != c.fp || s.OS() != c.os {
			t.Errorf("%s: %s %q, want %s %q", c.name, s.Fingerprint(), s.OS(), c.fp, c.os)
		}
	}

	v6 := make([]byte, 40)
	v6[0], v6[6], v6[7] = 0x60, 6, 61
	if s := ParseSYN(append(v6, syn(0, 64800, cat(mss1460, sackOK, ts, []byte{1, 3, 3, 7})...)[20:]...)); s == nil || s.Fingerprint() != "64_64800_2-4-8-1-3_1460_7" || s.TTL != 61 {
		t.Errorf("IPv6: %+v", s)
	}

	notSYN := syn(64, 1024)
	notSYN[20+13] = 0x10 // ACK
	udp := syn(64, 1024)
	udp[9] = 17
	broken := syn(64, 1024, 2, 40, 1, 1) // MSS claims 40 bytes
	for name, b := range map[string][]byte{"empty": nil, "not a SYN": notSYN, "UDP": udp, "short": syn(64, 1024)[:30]} {
		if s := ParseSYN(b); s != nil {
			t.Errorf("%s: parsed %+v", name, s)
		}
	}
	if s := ParseSYN(broken); s == nil || s.Fingerprint() != "64_1024_2__" {
		t.Errorf("malformed option: %+v", s)
	}
}
