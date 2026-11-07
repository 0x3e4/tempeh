package edge

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/privacypass"
)

// The algorithm of a type 2 token key: RSASSA-PSS with SHA-384, MGF1
// SHA-384 and a 48-byte salt (RFC 9578, 6.5).
const pssAlgorithm = "303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a203020130"

// issuer is a Privacy Pass issuer for tests: its key, and how it signs.
type issuer struct {
	priv *rsa.PrivateKey
	spki []byte
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	alg, _ := hex.DecodeString(pssAlgorithm)
	pk := x509.MarshalPKCS1PublicKey(&priv.PublicKey)
	spki, err := asn1.Marshal(struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}{asn1.RawValue{FullBytes: alg}, asn1.BitString{Bytes: pk, BitLength: len(pk) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	return &issuer{priv: priv, spki: spki}
}

func (is *issuer) directory() []byte {
	b, _ := json.Marshal(map[string]any{"issuer-request-uri": "https://issuer.example/request",
		"token-keys": []any{map[string]any{"token-type": 2, "token-key": privacypass.Encode(is.spki)}}})
	return b
}

// token is what a client gets from the issuer for a challenge: the blind
// signature, once unblinded, is plain RSASSA-PSS over the token's start.
func (is *issuer) token(t *testing.T, challenge []byte) string {
	t.Helper()
	raw := make([]byte, 98, privacypass.TokenSize)
	raw[1] = privacypass.TypeBlindRSA
	_, _ = rand.Read(raw[2:34])
	d := sha256.Sum256(challenge)
	copy(raw[34:66], d[:])
	id := sha256.Sum256(is.spki)
	copy(raw[66:98], id[:])
	digest := sha512.Sum384(raw)
	sig, err := rsa.SignPSS(rand.Reader, is.priv, crypto.SHA384, digest[:], &rsa.PSSOptions{SaltLength: 48})
	if err != nil {
		t.Fatal(err)
	}
	return privacypass.Encode(append(raw, sig...))
}

var challengeParam = regexp.MustCompile(`PrivateToken challenge="([^"]+)", token-key="([^"]+)", max-age="300"`)

func TestPrivateTokens(t *testing.T) {
	is := newIssuer(t)
	dir := t.TempDir()
	rule := "rules:\n  - id: test-challenge\n    when: req.path_normalized.startsWith(\"/guarded\")\n    action: challenge\n"
	if err := os.WriteFile(filepath.Join(dir, "challenge.yaml"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "policies: [../../policies, "+dir+"]\nchallenge: {difficulty: 4, private_tokens: {issuers: [issuer.example]}}\n")
	var asked []string
	h.srv.Tokens.Fetch = func(_ context.Context, url string) ([]byte, error) {
		asked = append(asked, url)
		return is.directory(), nil
	}
	h.get("/guarded", browserHeaders) // asks for the issuer's keys
	for range 200 {
		if len(h.srv.Tokens.Offers()) == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(asked) == 0 || asked[0] != "https://issuer.example/.well-known/private-token-issuer-directory" {
		t.Fatalf("asked %q", asked)
	}

	// The challenge: a 401 with a PrivateToken challenge, and the page.
	resp, ev, powToken := h.page("/guarded", browserHeaders)
	m := challengeParam.FindStringSubmatch(resp.Header.Get("WWW-Authenticate"))
	if resp.StatusCode != http.StatusUnauthorized || m == nil || powToken == "" || m[2] != privacypass.Encode(is.spki) {
		t.Fatalf("challenge: %d %q, page token %q", resp.StatusCode, resp.Header.Values("WWW-Authenticate"), powToken)
	}
	ch, err := privacypass.Decode(m[1])
	if err != nil {
		t.Fatal(err)
	}
	parsed := struct{ issuer, origin string }{string(ch[4 : 4+14]), string(ch[len(ch)-9:])}
	if parsed.issuer != "issuer.example" || parsed.origin != "127.0.0.1" || ch[18] != 32 {
		t.Fatalf("challenge %x: %+v", ch, parsed)
	}
	_ = ev

	// Safari's retry with the token: let through, cleared, and the
	// upstream never sees the token.
	tok := is.token(t, ch)
	withToken := map[string]string{"Authorization": `PrivateToken token="` + tok + `"`}
	for k, v := range browserHeaders {
		withToken[k] = v
	}
	resp, ev = h.get("/guarded", withToken)
	var clearance *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == clearanceCookie {
			clearance = c
		}
	}
	if resp.StatusCode != http.StatusOK || clearance == nil || findMatch(ev, "challenge.private_token") == nil || h.lastHdr.Get("Authorization") != "" {
		t.Fatalf("redeemed: %d, cookie %v, %s, upstream Authorization %q", resp.StatusCode, clearance, rules(ev), h.lastHdr.Get("Authorization"))
	}
	if h.srv.Counters.TokensRedeemed.Load() != 1 {
		t.Errorf("redeemed %d", h.srv.Counters.TokensRedeemed.Load())
	}

	// The same token again is refused: challenged again.
	if resp, _ := h.get("/guarded", withToken); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a token twice: %d", resp.StatusCode)
	}
	// A token for this client's challenge is worth nothing to another.
	other := map[string]string{"Authorization": `PrivateToken token="` + is.token(t, ch) + `"`,
		"User-Agent": browserUA + " Other", "Accept": "text/html", "Accept-Language": "en"}
	if resp, _ := h.get("/guarded", other); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("another client's token: %d", resp.StatusCode)
	}
	// Signed by someone else.
	forged := map[string]string{"Authorization": `PrivateToken token="` + newIssuer(t).token(t, ch) + `"`}
	for k, v := range browserHeaders {
		forged[k] = v
	}
	if resp, _ := h.get("/guarded", forged); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a forged token: %d", resp.StatusCode)
	}
	if n := h.srv.Counters.TokensRefused.Load(); n != 3 {
		t.Errorf("refused %d, want 3", n)
	}
}
