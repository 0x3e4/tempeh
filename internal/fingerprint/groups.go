package fingerprint

// The key exchange groups of TLS (supported_groups, RFC 8446 4.2.7), by
// their IANA code: the classical curves and finite fields, and the
// post-quantum ones built on ML-KEM (FIPS 203), alone or hybrid with a
// classical curve.

// maxGroups bounds the groups read from one hello: a browser offers about
// ten; the list is the client's writing.
const maxGroups = 64

var groupNames = map[uint16]string{
	23:     "secp256r1",
	24:     "secp384r1",
	25:     "secp521r1",
	29:     "x25519",
	30:     "x448",
	256:    "ffdhe2048",
	257:    "ffdhe3072",
	258:    "ffdhe4096",
	259:    "ffdhe6144",
	260:    "ffdhe8192",
	0x0200: "MLKEM512",
	0x0201: "MLKEM768",
	0x0202: "MLKEM1024",
	0x11eb: "SecP256r1MLKEM768",
	0x11ec: "X25519MLKEM768",
	0x11ed: "SecP384r1MLKEM1024",
	// The drafts before ML-KEM was standard, as Chrome 124 to 130
	// offered them: servers have dropped them since.
	0x6399: "X25519Kyber768Draft00",
	0x639a: "SecP256r1Kyber768Draft00",
}

// GroupName is a group's IANA name, "GREASE" for a GREASE value, or its
// code as 4-digit hex ("0x1234") for one not known here.
func GroupName(code uint16) string {
	if n, ok := groupNames[code]; ok {
		return n
	}
	if IsGREASE(code) {
		return "GREASE"
	}
	return "0x" + hex4(code)
}

// PostQuantum says a group's key exchange holds against a quantum
// computer: one of the standard ML-KEM groups, alone or hybrid. The Kyber
// drafts are not: they were never standard, and no server agrees to them
// now.
func PostQuantum(code uint16) bool {
	switch code {
	case 0x0200, 0x0201, 0x0202, 0x11eb, 0x11ec, 0x11ed:
		return true
	}
	return false
}

// OffersPostQuantum says the hello offers a post-quantum group.
func (h *ClientHello) OffersPostQuantum() bool {
	for _, g := range h.Groups {
		if PostQuantum(g) {
			return true
		}
	}
	return false
}
