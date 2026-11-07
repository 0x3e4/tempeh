package privacypass

import (
	"encoding/binary"
	"testing"
)

// FuzzRedeem: whatever a client puts in Authorization, reading it ends,
// and what reads as a token has a token's size and type. Keys come from
// issuers' directories: reading any bytes as one ends too.
func FuzzRedeem(f *testing.F) {
	f.Add(`PrivateToken token="`+Encode(make([]byte, TokenSize))+`"`, []byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Add(`privatetoken realm="x", token=AAAA`, []byte("junk"))
	f.Add(`PrivateToken token=""`, []byte{})
	f.Fuzz(func(t *testing.T, authorization string, spki []byte) {
		if enc, ok := TokenFrom(authorization); ok {
			if raw, err := Decode(enc); err == nil {
				if tok, err := ParseToken(raw); err == nil {
					if len(raw) != TokenSize || binary.BigEndian.Uint16(raw) != TypeBlindRSA || len(tok.Authenticator) != 256 {
						t.Fatalf("a token of %d bytes", len(raw))
					}
				}
			}
		}
		if k, err := ParseKey(spki); err == nil && k.Pub.N.BitLen() != 2048 {
			t.Fatalf("a key of %d bits", k.Pub.N.BitLen())
		}
	})
}
