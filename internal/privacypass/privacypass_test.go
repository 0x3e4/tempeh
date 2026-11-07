package privacypass

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

// RFC 9578, Appendix A.2, test vector 1.
const (
	rfcKey       = "30820152303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a2030201300382010f003082010a0282010100cb1aed6b6a95f5b1ce013a4cfcab25b94b2e64a23034e4250a7eab43c0df3a8c12993af12b111908d4b471bec31d4b6c9ad9cdda90612a2ee903523e6de5a224d6b02f09e5c374d0cfe01d8f529c500a78a2f67908fa682b5a2b430c81eaf1af72d7b5e794fc98a3139276879757ce453b526ef9bf6ceb99979b8423b90f4461a22af37aab0cf5733f7597abe44d31c732db68a181c6cbbe607d8c0e52e0655fd9996dc584eca0be87afbcd78a337d17b1dba9e828bbd81e291317144e7ff89f55619709b096cbb9ea474cead264c2073fe49740c01f00e109106066983d21e5f83f086e2e823c879cd43cef700d2a352a9babd612d03cad02db134b7e225a5f0203010001"
	rfcChallenge = "0002000e6973737565722e6578616d706c65208e7acc900e393381e8810b7c9e4a68b5163f1f880ab6688a6ffe780923609e88000e6f726967696e2e6578616d706c65"
	rfcToken     = "0002aa72019d1f951df197021ce63876fe8b0a02dc1c31a12b0a2dd1508d07827f055969f643b4cfda5196d4aa86aeb5368834f4f06de46950ed435b3b81bd036d44ca572f8982a9ca248a3056186322d93ca147266121ddeb5632c07f1f71cd2708bc6a21b533d07294b5e900faf5537dd3eb33cee4e08c9670d1e5358fd184b0e00c637174f5206b14c7bb0e724ebf6b56271e5aa2ed94c051c4a433d302b23bc52460810d489fb050f9de5c868c6c1b06e3849fd087629f704cc724bc0d0984d5c339686fcdd75f9a9cdd25f37f855f6f4c584d84f716864f546b696d620c5bd41a811498de84ff9740ba3003ba2422d26b91eb745c084758974642a42078201543246ddb58030ea8e722376aa82484dca9610a8fb7e018e396165462e17a03e40ea7e128c090a911ecc708066cb201833010c1ebd4e910fc8e27a1be467f78671836a508257123a45e4e0ae2180a434bd1037713466347a8ebe46439d3da1970"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRFCVector(t *testing.T) {
	k, err := ParseKey(unhex(t, rfcKey))
	if err != nil {
		t.Fatal(err)
	}
	ch := unhex(t, rfcChallenge)
	// The challenge as Marshal writes it: issuer.example, a context, origin.example.
	again, err := Challenge{Issuer: "issuer.example", Context: ch[19:51], Origins: []string{"origin.example"}}.Marshal()
	if err != nil || hex.EncodeToString(again) != rfcChallenge {
		t.Fatalf("marshal: %x %v", again, err)
	}
	raw := unhex(t, rfcToken)
	tok, err := ParseToken(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := tok.Verify(ch, k); err != nil {
		t.Fatalf("the RFC's token does not verify: %v", err)
	}
	// Any change breaks it.
	for i, mutate := range []func([]byte){
		func(b []byte) { b[5] ^= 1 },        // nonce
		func(b []byte) { b[len(b)-1] ^= 1 }, // signature
	} {
		bad := append([]byte(nil), raw...)
		mutate(bad)
		if tb, err := ParseToken(bad); err == nil && tb.Verify(ch, k) == nil {
			t.Errorf("mutation %d verifies", i)
		}
	}
	other, _ := Challenge{Issuer: "issuer.example", Origins: []string{"origin.example"}}.Marshal()
	if tok.Verify(other, k) == nil {
		t.Error("verifies against another challenge")
	}
}

// testKey makes an issuer key in the directory's form (RSASSA-PSS SPKI),
// and signs tokens with it as an issuer's blind signature ends up: plain
// RSASSA-PSS over the token's first 98 bytes.
func testKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(unhex(t, rfcKey), &info); err != nil {
		t.Fatal(err)
	}
	pk := x509.MarshalPKCS1PublicKey(&priv.PublicKey)
	info.PublicKey = asn1.BitString{Bytes: pk, BitLength: len(pk) * 8}
	spki, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	return priv, spki
}

// Sign makes a token for a challenge, as a client gets it from an issuer.
func Sign(t *testing.T, priv *rsa.PrivateKey, k *Key, challenge []byte) []byte {
	t.Helper()
	raw := make([]byte, 98, TokenSize)
	raw[1] = TypeBlindRSA
	_, _ = rand.Read(raw[2:34])
	d := sha256.Sum256(challenge)
	copy(raw[34:66], d[:])
	copy(raw[66:98], k.ID[:])
	digest := sha512.Sum384(raw)
	sig, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA384, digest[:], &rsa.PSSOptions{SaltLength: 48})
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, sig...)
}

func TestDirectoryAndOwnKey(t *testing.T) {
	priv, spki := testKey(t)
	_, later := testKey(t)
	now := time.Now()
	dir, _ := json.Marshal(map[string]any{"issuer-request-uri": "https://issuer.example/request", "token-keys": []any{
		map[string]any{"token-type": 2, "token-key": Encode(later), "not-before": now.Add(time.Hour).Unix()},
		map[string]any{"token-type": 1, "token-key": "AAAA"},
		map[string]any{"token-type": 2, "token-key": Encode(spki)},
	}})
	keys, offer, err := ParseDirectory(dir, now)
	if err != nil || len(keys) != 2 || offer.ID != keys[1].ID {
		t.Fatalf("directory: %d keys, offer %v, %v", len(keys), offer, err)
	}
	ch, _ := Challenge{Issuer: "issuer.example", Context: make([]byte, 32), Origins: []string{"shop.example.com"}}.Marshal()
	tok, err := ParseToken(Sign(t, priv, offer, ch))
	if err != nil || tok.Verify(ch, offer) != nil {
		t.Fatalf("own token: %v", err)
	}
	if tok.Verify(ch, keys[0]) == nil {
		t.Error("verifies with another key")
	}
	if _, _, err := ParseDirectory([]byte(`{"token-keys":[{"token-type":2,"token-key":"`+Encode(later)+`","not-before":`+strconv.FormatInt(now.Add(time.Hour).Unix(), 10)+`}]}`), now); err == nil {
		t.Error("a directory with no key valid now is taken")
	}
}

func TestParseKeyRefuses(t *testing.T) {
	plain, _ := rsa.GenerateKey(rand.Reader, 2048)
	spki, _ := x509.MarshalPKIXPublicKey(&plain.PublicKey) // rsaEncryption, not RSASSA-PSS
	if _, err := ParseKey(spki); err == nil {
		t.Error("an rsaEncryption key is taken")
	}
	if _, err := ParseKey([]byte("junk")); err == nil {
		t.Error("junk is taken")
	}
}

func TestTokenFrom(t *testing.T) {
	for in, want := range map[string]string{
		`PrivateToken token="abc="`:            "abc=",
		`privatetoken token=abc`:               "abc",
		`PrivateToken realm="x", token="d-_="`: "d-_=",
		`Bearer abc`:                           "",
	} {
		got, _ := TokenFrom(in)
		if got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
