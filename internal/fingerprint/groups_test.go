package fingerprint

import (
	"crypto/tls"
	"testing"
)

// The hello's groups are read in order, GREASE and all, bounded; a group
// is named as IANA does, and post-quantum only for the ML-KEM ones.
func TestGroups(t *testing.T) {
	groups := []byte{0, 10, 0x2a, 0x2a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x63, 0x99}
	rec := buildClientHello([]uint16{0x1301}, map[uint16][]byte{0x000a: groups}, []uint16{0x000a})
	h, err := ParseClientHello(rec[5:])
	if err != nil {
		t.Fatal(err)
	}
	want := []uint16{0x2a2a, 0x11ec, 0x001d, 0x0017, 0x6399}
	if len(h.Groups) != len(want) {
		t.Fatalf("groups %x", h.Groups)
	}
	for i, g := range want {
		if h.Groups[i] != g {
			t.Errorf("group %d: %x", i, h.Groups[i])
		}
	}
	if !h.OffersPostQuantum() {
		t.Error("X25519MLKEM768 offered, not seen")
	}
	for code, name := range map[uint16]string{0x11ec: "X25519MLKEM768", 29: "x25519", 23: "secp256r1", 0x2a2a: "GREASE", 0x1234: "0x1234", 0x6399: "X25519Kyber768Draft00"} {
		if got := GroupName(code); got != name {
			t.Errorf("GroupName(%#x) = %q, want %q", code, got, name)
		}
	}
	if PostQuantum(0x6399) || PostQuantum(29) || !PostQuantum(0x11eb) || !PostQuantum(0x11ed) || !PostQuantum(0x0201) {
		t.Error("post-quantum groups")
	}
	// Only the Kyber draft: not a post-quantum offer tempeh can take.
	draft := buildClientHello([]uint16{0x1301}, map[uint16][]byte{0x000a: {0, 4, 0x63, 0x99, 0, 0x1d}}, []uint16{0x000a})
	if h, _ := ParseClientHello(draft[5:]); h.OffersPostQuantum() {
		t.Error("the draft counted as post-quantum")
	}
	// A list longer than any client's is cut.
	long := make([]byte, 2+2*200)
	long[0], long[1] = byte(400>>8), byte(400&0xff)
	big := buildClientHello([]uint16{0x1301}, map[uint16][]byte{0x000a: long}, []uint16{0x000a})
	if h, _ := ParseClientHello(big[5:]); len(h.Groups) != maxGroups {
		t.Errorf("kept %d groups", len(h.Groups))
	}
}

// A QUIC hello, read by crypto/tls, gives its groups as the TCP parser
// does: in order, bounded, and what post-quantum reads.
func TestFromInfoGroups(t *testing.T) {
	hi := &tls.ClientHelloInfo{SupportedCurves: []tls.CurveID{0x2a2a, tls.X25519MLKEM768, tls.X25519}}
	h := FromInfo(hi, true)
	if len(h.Groups) != 3 || h.Groups[1] != uint16(tls.X25519MLKEM768) || !h.OffersPostQuantum() {
		t.Errorf("groups %x, post-quantum %v", h.Groups, h.OffersPostQuantum())
	}
	many := make([]tls.CurveID, 1000)
	if h := FromInfo(&tls.ClientHelloInfo{SupportedCurves: many}, true); len(h.Groups) != maxGroups {
		t.Errorf("%d groups kept", len(h.Groups))
	}
}
