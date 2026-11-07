package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// publicKey is a key of the provider's key set, with the algorithms it
// may verify.
type publicKey struct {
	key crypto.PublicKey
	alg string // the JWK's "alg", if it names one
}

// verify checks an ID token's signature against the provider's keys and
// returns its claims. Only asymmetric algorithms are accepted: "none" and
// the HMAC ones (keyed with the client secret) never verify.
func (p *Provider) verify(ctx context.Context, token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("id token: not a JWS")
	}
	var hdr struct {
		Alg  string `json:"alg"`
		Kid  string `json:"kid"`
		Crit []any  `json:"crit"`
	}
	if err := decodePart(parts[0], &hdr); err != nil {
		return nil, fmt.Errorf("id token header: %w", err)
	}
	if len(hdr.Crit) > 0 {
		return nil, errors.New("id token: critical header parameters")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("id token: signature not base64url")
	}
	key, err := p.key(ctx, hdr.Kid, hdr.Alg)
	if err != nil {
		return nil, err
	}
	if err := checkSignature(hdr.Alg, key, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := decodePart(parts[1], &claims); err != nil {
		return nil, fmt.Errorf("id token claims: %w", err)
	}
	return claims, nil
}

func decodePart(s string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return errors.New("not base64url")
	}
	return json.Unmarshal(b, v)
}

func checkSignature(alg string, k publicKey, signed, sig []byte) error {
	if k.alg != "" && k.alg != alg {
		return fmt.Errorf("id token: signed with %s by a key for %s", clip(alg), k.alg)
	}
	bad := errors.New("id token: bad signature")
	switch alg {
	case "RS256", "PS256":
		pub, ok := k.key.(*rsa.PublicKey)
		if !ok {
			return bad
		}
		sum := sha256.Sum256(signed)
		if alg == "RS256" {
			if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
				return bad
			}
		} else if rsa.VerifyPSS(pub, crypto.SHA256, sum[:], sig, nil) != nil {
			return bad
		}
	case "ES256", "ES384":
		pub, ok := k.key.(*ecdsa.PublicKey)
		size, curve := 32, elliptic.P256()
		var digest []byte
		if alg == "ES384" {
			size, curve = 48, elliptic.P384()
			d := sha512.Sum384(signed)
			digest = d[:]
		} else {
			d := sha256.Sum256(signed)
			digest = d[:]
		}
		if !ok || pub.Curve != curve || len(sig) != 2*size {
			return bad
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return bad
		}
	case "EdDSA":
		pub, ok := k.key.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(pub, signed, sig) {
			return bad
		}
	default:
		return fmt.Errorf("id token: algorithm %q not accepted", clip(alg))
	}
	return nil
}

// key finds the key that signed a token: by kid, or the only key the
// provider has when the token names none. A kid it does not know makes it
// fetch the key set again (the provider rotated its keys), at most once a
// minute. While the provider does not answer, the keys it had serve.
func (p *Provider) key(ctx context.Context, kid, alg string) (publicKey, error) {
	p.mu.Lock()
	keys, at, tried := p.keys, p.keysAt, p.keysTry
	p.mu.Unlock()
	fresh := keys != nil && p.now().Sub(at) < cacheFor
	if k, ok := pick(keys, kid, alg); ok && fresh {
		return k, nil
	}
	if !fresh || p.now().Sub(tried) >= refetchGap {
		err := p.fetchKeys(ctx)
		p.mu.Lock()
		keys = p.keys
		p.mu.Unlock()
		if err != nil && keys == nil {
			return publicKey{}, err
		}
	}
	if k, ok := pick(keys, kid, alg); ok {
		return k, nil
	}
	return publicKey{}, fmt.Errorf("id token: signed with a key the provider does not publish (kid %q)", clip(kid))
}

func pick(keys map[string]publicKey, kid, alg string) (publicKey, bool) {
	if kid != "" {
		k, ok := keys[kid]
		return k, ok
	}
	var found publicKey
	n := 0
	for _, k := range keys {
		if k.alg == "" || k.alg == alg {
			found, n = k, n+1
		}
	}
	return found, n == 1
}

func (p *Provider) fetchKeys(ctx context.Context) error {
	p.mu.Lock()
	p.keysTry = p.now()
	p.mu.Unlock()
	m, err := p.metadata(ctx)
	if err != nil {
		return err
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := p.getJSON(ctx, m.JWKSURI, &set); err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	keys := map[string]publicKey{}
	for i, raw := range set.Keys {
		k, kid, ok := parseJWK(raw)
		if !ok {
			continue
		}
		if kid == "" {
			kid = fmt.Sprintf("#%d", i) // reachable only for tokens without a kid
		}
		keys[kid] = k
	}
	if len(keys) == 0 {
		return errors.New("keys: no usable signing key in the provider's key set")
	}
	p.mu.Lock()
	p.keys, p.keysAt = keys, p.now()
	p.mu.Unlock()
	return nil
}

// parseJWK reads a signing key of an RSA, EC (P-256, P-384) or OKP
// (Ed25519) JWK. Keys for encryption are left out.
func parseJWK(raw json.RawMessage) (publicKey, string, bool) {
	var j struct {
		Kty, Kid, Use, Alg, Crv, N, E, X, Y string
	}
	if json.Unmarshal(raw, &j) != nil || j.Use != "" && j.Use != "sig" {
		return publicKey{}, "", false
	}
	b := func(s string) []byte {
		v, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil {
			return nil
		}
		return v
	}
	k := publicKey{alg: j.Alg}
	switch j.Kty {
	case "RSA":
		n, e := b(j.N), b(j.E)
		if len(n) < 256 || len(e) == 0 || len(e) > 4 { // at least 2048 bits
			return publicKey{}, "", false
		}
		k.key = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	case "EC":
		var curve elliptic.Curve
		switch j.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return publicKey{}, "", false
		}
		x, y := b(j.X), b(j.Y)
		size := (curve.Params().BitSize + 7) / 8
		if len(x) != size || len(y) != size {
			return publicKey{}, "", false
		}
		// ParseUncompressedPublicKey refuses points that are not on the curve.
		uncompressed := append(append([]byte{4}, x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return publicKey{}, "", false
		}
		k.key = pub
	case "OKP":
		x := b(j.X)
		if j.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize {
			return publicKey{}, "", false
		}
		k.key = ed25519.PublicKey(x)
	default:
		return publicKey{}, "", false
	}
	return k, j.Kid, true
}
