package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// The raw form is the spec's JA4_r, and its parts hash to the JA4's.
func TestJA4R(t *testing.T) {
	var c Capture
	c.Feed(specHello())
	if !c.Done() || c.Hello == nil {
		t.Fatal("capture did not complete")
	}
	raw := JA4R(c.Hello)
	const want = "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_" +
		"0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"
	if raw != want {
		t.Fatalf("JA4R\n got %s\nwant %s", raw, want)
	}
	h12 := func(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:])[:12] }
	parts := strings.SplitN(raw, "_", 3)
	if got := parts[0] + "_" + h12(parts[1]) + "_" + h12(parts[2]); got != JA4(c.Hello) {
		t.Errorf("the raw form hashes to %s, the JA4 is %s", got, JA4(c.Hello))
	}
	r, ok := ParseJA4R(raw)
	if !ok || r.A != "t13d1516h2" || len(r.Ciphers) != 15 || len(r.Extensions) != 14 || len(r.Sigs) != 8 || r.Ciphers[4] != "1301" {
		t.Errorf("parsed: %v %+v", ok, r)
	}
}

// A hello with too much to keep has no raw form; its JA4 stays.
func TestJA4RTooLong(t *testing.T) {
	many := make([]uint16, 300)
	for i := range many {
		many[i] = uint16(0x0100 + i)
	}
	h := &ClientHello{LegacyVersion: 0x0303, CipherSuites: many}
	if JA4R(h) != "" || JA4(h) == "" {
		t.Errorf("JA4R %q, JA4 %q", JA4R(h), JA4(h))
	}
	// No extensions and no signature algorithms: the parts are empty.
	h = &ClientHello{LegacyVersion: 0x0303, CipherSuites: []uint16{0x002f}}
	if got := JA4R(h); got != "t12i0100"+"00_002f_" {
		t.Errorf("bare hello: %q", got)
	}
	if r, ok := ParseJA4R("t12i010000_002f_"); !ok || len(r.Ciphers) != 1 || len(r.Extensions) != 0 || len(r.Sigs) != 0 {
		t.Errorf("bare parse: %v %+v", ok, r)
	}
}

// What is read back from a log is checked as what came off the wire.
func TestParseJA4RRefuses(t *testing.T) {
	for _, s := range []string{"", "t13d1516h2", "<img src=x_1301_0005", "T13D1516H2_1301_0005", "t13d1516h2_zzzz_0005", "t13d1516h2_1301,_0005", "short_1301_0005",
		"t13d1516h2_1301_0005_0403_x", "t13d1516h2_1301_0005_<script>", strings.Repeat("a", MaxJA4R+1)} {
		if _, ok := ParseJA4R(s); ok {
			t.Errorf("%q parsed", s)
		}
	}
}

func TestNames(t *testing.T) {
	n := Names()
	if n.Ciphers["1301"] != "TLS_AES_128_GCM_SHA256" || n.Extensions["0000"] != "server_name" || n.SigAlgs["0807"] != "ed25519" {
		t.Errorf("names: %v %v %v", n.Ciphers["1301"], n.Extensions["0000"], n.SigAlgs["0807"])
	}
	weak := map[string]bool{}
	for _, w := range n.Weak {
		weak[w] = true
	}
	for code, want := range map[string]bool{"0005": true, "000a": true, "0003": true, "0018": true, "0001": true, "1301": false, "c02f": false, "00ff": false} {
		if weak[code] != want {
			t.Errorf("%s (%s) weak %v", code, n.Ciphers[code], weak[code])
		}
	}
	if HexName("c02f") != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" || HexName("beef") != "" || HexName("C02F") != "" {
		t.Error("HexName")
	}
}
