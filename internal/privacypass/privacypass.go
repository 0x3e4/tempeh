// Package privacypass lets an origin accept Privacy Pass tokens (RFC 9576
// to 9578) in place of a challenge: Apple's Private Access Tokens, which
// Safari on iOS and macOS fetches without asking anyone anything. Only
// publicly verifiable tokens (type 0x0002, Blind RSA 2048): the origin
// needs the issuer's public key, not the issuer. Standard library only.
package privacypass

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// TypeBlindRSA is the publicly verifiable token type (RFC 9578, 6).
const TypeBlindRSA = 0x0002

// TokenSize is the size of a type 0x0002 token: type, nonce, challenge
// digest, key id, authenticator.
const TokenSize = 2 + 32 + 32 + 32 + 256

var oidRSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}

// Key is an issuer's public key, as its directory lists it.
type Key struct {
	ID  [32]byte // SHA-256 of the SPKI: the token_key_id
	Pub *rsa.PublicKey
	// SPKI is the DER the directory gave, sent to clients in token-key.
	SPKI []byte
}

// ParseKey reads a type 0x0002 token key: a DER SubjectPublicKeyInfo with
// the RSASSA-PSS OID (which crypto/x509 does not parse) around a 2048-bit
// RSA key.
func ParseKey(spki []byte) (*Key, error) {
	var info struct {
		Algorithm struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(spki, &info)
	if err != nil || len(rest) > 0 {
		return nil, errors.New("token key: not a SubjectPublicKeyInfo")
	}
	if !info.Algorithm.OID.Equal(oidRSAPSS) {
		return nil, fmt.Errorf("token key: algorithm %v, not RSASSA-PSS", info.Algorithm.OID)
	}
	pub, err := x509.ParsePKCS1PublicKey(info.PublicKey.RightAlign())
	if err != nil {
		return nil, fmt.Errorf("token key: %w", err)
	}
	if pub.N.BitLen() != 2048 {
		return nil, fmt.Errorf("token key: %d bits, not 2048", pub.N.BitLen())
	}
	return &Key{ID: sha256.Sum256(spki), Pub: pub, SPKI: append([]byte(nil), spki...)}, nil
}

// Challenge is a TokenChallenge (RFC 9577, 2.1.1) for type 0x0002.
type Challenge struct {
	Issuer string // the issuer's server name
	// Context binds the token to this challenge: 32 bytes, or none.
	Context []byte
	// Origins are the origin names the token may be redeemed at; empty:
	// any.
	Origins []string
}

// Marshal writes the challenge as it goes on the wire.
func (c Challenge) Marshal() ([]byte, error) {
	origins := strings.Join(c.Origins, ",")
	switch {
	case c.Issuer == "" || len(c.Issuer) > 0xffff:
		return nil, errors.New("challenge: issuer name of 1 to 65535 bytes")
	case len(c.Context) != 0 && len(c.Context) != 32:
		return nil, errors.New("challenge: redemption context of 0 or 32 bytes")
	case len(origins) > 0xffff:
		return nil, errors.New("challenge: origin info longer than 65535 bytes")
	}
	var b bytes.Buffer
	b.Write([]byte{TypeBlindRSA >> 8, TypeBlindRSA & 0xff})
	_ = binary.Write(&b, binary.BigEndian, uint16(len(c.Issuer)))
	b.WriteString(c.Issuer)
	b.WriteByte(byte(len(c.Context)))
	b.Write(c.Context)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(origins)))
	b.WriteString(origins)
	return b.Bytes(), nil
}

// Token is a type 0x0002 token (RFC 9577, 2.2.1).
type Token struct {
	Nonce           [32]byte
	ChallengeDigest [32]byte
	KeyID           [32]byte
	Authenticator   []byte
	raw             []byte
}

// ParseToken reads a token.
func ParseToken(raw []byte) (*Token, error) {
	if len(raw) != TokenSize {
		return nil, fmt.Errorf("token: %d bytes, not %d", len(raw), TokenSize)
	}
	if t := binary.BigEndian.Uint16(raw); t != TypeBlindRSA {
		return nil, fmt.Errorf("token: type %#04x, not %#04x", t, TypeBlindRSA)
	}
	t := &Token{Authenticator: raw[98:], raw: raw}
	copy(t.Nonce[:], raw[2:34])
	copy(t.ChallengeDigest[:], raw[34:66])
	copy(t.KeyID[:], raw[66:98])
	return t, nil
}

// Verify checks that t answers the challenge (its wire form) and was
// signed with k: RSASSA-PSS with SHA-384 and MGF1-SHA-384 over the token's
// first 98 bytes (RFC 9578, 6.4). The salt is 48 bytes for
// RSABSSA-SHA384-PSS and none for the PSSZERO variant; both are taken.
func (t *Token) Verify(challenge []byte, k *Key) error {
	if sha256.Sum256(challenge) != t.ChallengeDigest {
		return errors.New("token: answers another challenge")
	}
	if t.KeyID != k.ID {
		return errors.New("token: signed with another key")
	}
	digest := sha512.Sum384(t.raw[:98])
	if err := rsa.VerifyPSS(k.Pub, crypto.SHA384, digest[:], t.Authenticator, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}); err != nil {
		return errors.New("token: signature does not verify")
	}
	return nil
}

// Encode is base64url with padding, as RFC 9577 writes challenge,
// token-key and token.
func Encode(b []byte) string { return base64.URLEncoding.EncodeToString(b) }

// Decode reads base64url, with or without padding.
func Decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// TokenFrom returns the token of an Authorization header in the
// PrivateToken scheme (RFC 9577, 2.2.2): PrivateToken token="...".
func TokenFrom(authorization string) (string, bool) {
	scheme, params, ok := strings.Cut(strings.TrimSpace(authorization), " ")
	if !ok || !strings.EqualFold(scheme, "PrivateToken") {
		return "", false
	}
	for _, p := range strings.Split(params, ",") {
		name, value, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), "token") {
			return strings.Trim(strings.TrimSpace(value), `"`), true
		}
	}
	return "", false
}

// IsPrivateToken reports whether an Authorization header is in the
// PrivateToken scheme.
func IsPrivateToken(authorization string) bool {
	scheme, _, _ := strings.Cut(strings.TrimSpace(authorization), " ")
	return strings.EqualFold(scheme, "PrivateToken")
}
