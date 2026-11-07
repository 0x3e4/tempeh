package verify

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/engine"
)

// RFC 9421 appendix B.2.6: the signature base and the signature over the
// test request with test-key-ed25519.
func TestRFC9421Ed25519(t *testing.T) {
	block, _ := pem.Decode([]byte("-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=\n-----END PUBLIC KEY-----\n"))
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key := k.(ed25519.PublicKey)
	r := &engine.Request{Method: "POST", Host: "example.com", Path: "/foo", Query: "param=Value&Pet=dog", Scheme: "https",
		Headers: map[string]string{
			"date": "Tue, 20 Apr 2021 02:07:55 GMT", "content-type": "application/json", "content-length": "18",
		}}
	in, err := parseDictionary(`sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`)
	if err != nil {
		t.Fatal(err)
	}
	base, err := signatureBase(r, in[0])
	if err != nil {
		t.Fatal(err)
	}
	want := `"date": Tue, 20 Apr 2021 02:07:55 GMT
"@method": POST
"@path": /foo
"@authority": example.com
"content-type": application/json
"content-length": 18
"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`
	if base != want {
		t.Fatalf("signature base:\n%s\nwant:\n%s", base, want)
	}
	sigs, _ := parseDictionary(`sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:`)
	if !ed25519.Verify(key, []byte(base), sigs[0].item.val.([]byte)) {
		t.Fatal("RFC 9421 B.2.6 signature does not verify")
	}
	// The JWK of the same key (appendix B.1.4) gives the same bytes.
	x, _ := base64.RawURLEncoding.DecodeString("JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs")
	if !key.Equal(ed25519.PublicKey(x)) {
		t.Fatal("JWK and PEM differ")
	}
}

// The kid ChatGPT publishes is the JWK thumbprint tempeh computes.
func TestThumbprint(t *testing.T) {
	dir := `{"keys":[{"crv":"Ed25519","kty":"OKP","x":"P_1c4SX6fCavDcq6FRegWcVvaOKsp_aXHPEN1FcKDIA","kid":"ArwjqcCqtA5oxEWkzXGC-To_0A9whHmajCHtfe8I9aY","use":"sig","nbf":1735689600,"exp":1793714686}],"signature_agent":"https://chatgpt.com","purpose":"ai"}`
	keys, err := parseDirectory([]byte(dir), time.Unix(1780000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["ArwjqcCqtA5oxEWkzXGC-To_0A9whHmajCHtfe8I9aY"]; !ok {
		t.Fatalf("thumbprints: %v", keys)
	}
	if _, err := parseDirectory([]byte(dir), time.Unix(1800000000, 0)); err == nil {
		t.Fatal("an expired key was used")
	}
}

type signer struct {
	priv  ed25519.PrivateKey
	keyid string
}

func newSigner() signer {
	pub, priv, _ := ed25519.GenerateKey(nil)
	x := base64.RawURLEncoding.EncodeToString(pub)
	return signer{priv, thumbprint(x)}
}

// sign signs like a Web Bot Auth agent, building the base by hand.
func (s signer) sign(r *engine.Request, agent string, created, expires int64, nonce string) {
	params := fmt.Sprintf(`("@authority" "signature-agent");created=%d;keyid="%s";alg="ed25519";expires=%d;nonce="%s";tag="web-bot-auth"`,
		created, s.keyid, expires, nonce)
	base := "\"@authority\": " + r.Host + "\n\"signature-agent\": \"" + agent + "\"\n\"@signature-params\": " + params
	r.Headers["signature-agent"] = `"` + agent + `"`
	r.Headers["signature-input"] = "sig1=" + params
	r.Headers["signature"] = "sig1=:" + base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, []byte(base))) + ":"
}

func TestWebBotAuth(t *testing.T) {
	sg := newSigner()
	x := base64.RawURLEncoding.EncodeToString(sg.priv.Public().(ed25519.PublicKey))
	dir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != DirectoryPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/http-message-signatures-directory+json")
		fmt.Fprintf(w, `{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q}]}`, x)
	}))
	defer dir.Close()
	origin := dir.URL // https://127.0.0.1:port

	s := NewSignatures([]classify.Agent{{Origin: origin, Name: "Test agent", Operator: "test", Purpose: "agent"}}, time.Hour, nil)
	served := func(h string) bool { return h == "shop.example.com" || h == "other.example.com" }
	s.Serves = served
	s.client.Transport = dir.Client().Transport
	s.Refresh(t.Context())

	now := time.Now().Unix()
	req := func() *engine.Request {
		return &engine.Request{Method: "GET", Host: "shop.example.com", Path: "/", Scheme: "https", Headers: map[string]string{}}
	}
	r := req()
	sg.sign(r, origin, now, now+60, "n1")
	if a, ok := s.Verify(r); !ok || a.Name != "Test agent" {
		t.Fatalf("valid signature: %v %+v", ok, a)
	}
	if _, ok := s.Verify(r); ok {
		t.Fatal("replayed nonce accepted")
	}

	r = req()
	sg.sign(r, origin, now, now+60, "n2")
	r.Host = "other.example.com" // signed for another host
	if _, ok := s.Verify(r); ok {
		t.Fatal("signature for another authority accepted")
	}

	// Regression: a signature the agent made for attacker.example, replayed
	// here with that host in Host. The client connected to shop.example.com
	// (SNI), so the covered authority is not this site.
	r = req()
	r.Host = "attacker.example"
	sg.sign(r, origin, now, now+60, "n2b")
	r.TLS.SNI = "shop.example.com"
	if _, ok := s.Verify(r); ok {
		t.Fatal("signature made for another site accepted with that site in Host")
	}
	r = req()
	sg.sign(r, origin, now, now+60, "n2c")
	r.Host, r.TLS.SNI = "shop.example.com:443", "Shop.Example.com."
	if _, ok := s.Verify(r); !ok {
		t.Fatal("signature for the site the client connected to refused")
	}
	// The replay with the foreign site in the handshake as well: SNI and
	// Host agree, but the site is not one served here.
	r = req()
	r.Host = "attacker.example"
	sg.sign(r, origin, now, now+60, "n2g")
	r.TLS.Source, r.TLS.SNI = "edge", "attacker.example"
	if _, ok := s.Verify(r); ok {
		t.Fatal("a signature for a site not served here was accepted")
	}
	// Without knowing what it serves, nothing verifies.
	r = req()
	sg.sign(r, origin, now, now+60, "n2h")
	if _, ok := NewSignatures(nil, time.Hour, nil).Verify(r); ok {
		t.Fatal("verified without Serves")
	}

	// The same replay without SNI, over tempeh's own TLS: no name to bind
	// to is no binding, so no verification.
	r = req()
	r.Host = "attacker.example"
	sg.sign(r, origin, now, now+60, "n2d")
	r.TLS.Source = "edge"
	if _, ok := s.Verify(r); ok {
		t.Fatal("a signature over TLS without SNI was accepted")
	}
	// A client's X-Forwarded-Proto doesn't make the scheme it signed:
	// r.Scheme already holds what a trusted proxy said.
	plain := &engine.Request{Scheme: "http", Headers: map[string]string{"x-forwarded-proto": "https"}}
	if v, err := componentValue(plain, "@scheme", sfItem{}); err != nil || v != "http" {
		t.Fatalf("@scheme %q %v", v, err)
	}
	// Oversized signature headers cost nothing: real ones are small.
	r = req()
	sg.sign(r, origin, now, now+60, "n2f")
	r.Headers["signature-agent"] += strings.Repeat(";a", 3000)
	if _, ok := s.Verify(r); ok {
		t.Fatal("a 6 KB Signature-Agent was parsed")
	}

	r = req()
	sg.sign(r, origin, now-7200, now-3600, "n3")
	if _, ok := s.Verify(r); ok {
		t.Fatal("expired signature accepted")
	}
	r = req()
	sg.sign(r, origin, now, now+7200, "n4")
	if _, ok := s.Verify(r); ok {
		t.Fatal("signature living longer than max_age accepted")
	}

	// An agent that is not configured: never fetched, never verified.
	other := newSigner()
	r = req()
	other.sign(r, "https://evil.example", now, now+60, "n5")
	if _, ok := s.Verify(r); ok {
		t.Fatal("unknown agent accepted")
	}
	s.mu.Lock()
	_, fetched := s.keys["https://evil.example"]
	s.mu.Unlock()
	if fetched {
		t.Fatal("tempeh fetched keys of an agent named in a request")
	}

	// A known agent, signed with a key it does not publish.
	r = req()
	other.sign(r, origin, now, now+60, "n6")
	if _, ok := s.Verify(r); ok {
		t.Fatal("foreign key accepted")
	}

	// A signature that doesn't cover the host would be good for any site:
	// whoever saw it once could replay it anywhere.
	r = req()
	loose := fmt.Sprintf(`("signature-agent");created=%d;keyid="%s";expires=%d;tag="web-bot-auth"`, now, sg.keyid, now+60)
	r.Headers["signature-agent"] = `"` + origin + `"`
	r.Headers["signature-input"] = "sig1=" + loose
	r.Headers["signature"] = "sig1=:" + base64.StdEncoding.EncodeToString(ed25519.Sign(sg.priv,
		[]byte("\"signature-agent\": \""+origin+"\"\n\"@signature-params\": "+loose))) + ":"
	if _, ok := s.Verify(r); ok {
		t.Fatal("signature without @authority accepted")
	}

	// The dictionary form of Signature-Agent.
	r = req()
	params := fmt.Sprintf(`("@authority" "signature-agent";key="a1");created=%d;keyid="%s";expires=%d;tag="web-bot-auth"`, now, sg.keyid, now+60)
	base := "\"@authority\": shop.example.com\n\"signature-agent\";key=\"a1\": \"" + origin + "\"\n\"@signature-params\": " + params
	r.Headers["signature-agent"] = `a1="` + origin + `"`
	r.Headers["signature-input"] = "a1=" + params
	r.Headers["signature"] = "a1=:" + base64.StdEncoding.EncodeToString(ed25519.Sign(sg.priv, []byte(base))) + ":"
	if _, ok := s.Verify(r); !ok {
		t.Fatal("dictionary Signature-Agent not verified")
	}

	// With a cluster, a nonce another worker saw is a replay here too; when
	// the cluster can't be asked, this worker's own memory decides.
	claimed := map[string]bool{}
	down := false
	s.Claim = func(nonce string, _ time.Time) (bool, error) {
		if down {
			return false, errors.New("redis down")
		}
		isNew := !claimed[nonce]
		claimed[nonce] = true
		return isNew, nil
	}
	r = req()
	sg.sign(r, origin, now, now+60, "n7")
	if _, ok := s.Verify(r); !ok {
		t.Fatal("first use of a nonce refused")
	}
	if len(claimed) != 1 {
		t.Fatalf("claimed %v", claimed)
	}
	for k := range claimed {
		if strings.Contains(k, "n7") {
			t.Errorf("the nonce went to the cluster as it is: %q", k)
		}
	}
	other2 := NewSignatures([]classify.Agent{{Origin: origin, Name: "Test agent"}}, time.Hour, nil)
	other2.client.Transport = dir.Client().Transport
	other2.Refresh(t.Context())
	other2.Claim = s.Claim // another worker of the same cluster
	other2.Serves = served
	if _, ok := other2.Verify(r); ok {
		t.Fatal("a nonce used on another worker accepted")
	}
	down = true
	r = req()
	sg.sign(r, origin, now, now+60, "n8")
	if _, ok := s.Verify(r); !ok {
		t.Fatal("refused while the cluster is down")
	}
	if _, ok := s.Verify(r); ok {
		t.Fatal("replay accepted while the cluster is down")
	}
}

func TestStructuredFields(t *testing.T) {
	d, err := parseDictionary(`sig1=("@authority" "signature-agent";key="a");created=1;keyid="k";tag="web-bot-auth", sig2=?0, x=tok;p=1.5`)
	if err != nil || len(d) != 3 {
		t.Fatalf("%v %+v", err, d)
	}
	if got := serializeMember(d[0]); got != `("@authority" "signature-agent";key="a");created=1;keyid="k";tag="web-bot-auth"` {
		t.Errorf("inner list: %s", got)
	}
	if got := serializeMember(d[2]); got != "tok;p=1.5" {
		t.Errorf("token: %s", got)
	}
	for _, bad := range []string{`a=(1`, `a="x`, `A=1`, `a=1,`, `a=:%%:`} {
		if _, err := parseDictionary(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if !strings.Contains(serializeBare(`a"b\c`), `\"`) {
		t.Error("string escaping")
	}
}

// Regression: an agent's key verifies only inside its window, checked when
// it is used, and only while the directory still lists it. Before, a key
// stayed trusted after its exp until the hourly refetch, and for ever once
// the directory was emptied, gone or unreachable.
func TestWebBotAuthKeyRevocation(t *testing.T) {
	old, rotated := newSigner(), newSigner()
	xOld := base64.RawURLEncoding.EncodeToString(old.priv.Public().(ed25519.PublicKey))
	xNew := base64.RawURLEncoding.EncodeToString(rotated.priv.Public().(ed25519.PublicKey))
	t0 := time.Unix(1_800_000_000, 0)
	clock := t0
	answer := ""
	dir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch answer {
		case "gone":
			http.Error(w, "gone", http.StatusGone)
		case "down":
			http.Error(w, "down", http.StatusInternalServerError)
		default:
			io.WriteString(w, answer)
		}
	}))
	defer dir.Close()
	origin := dir.URL
	s := NewSignatures([]classify.Agent{{Origin: origin, Name: "Test agent", Operator: "test", Purpose: "agent"}}, time.Hour, nil)
	s.Serves = func(h string) bool { return h == "shop.example.com" }
	s.client.Transport = dir.Client().Transport
	s.now = func() time.Time { return clock }
	n := 0
	verified := func(sg signer) bool {
		n++
		r := &engine.Request{Method: "GET", Host: "shop.example.com", Path: "/", Scheme: "https", Headers: map[string]string{}}
		sg.sign(r, origin, clock.Unix(), clock.Unix()+60, fmt.Sprint("n", n))
		_, ok := s.Verify(r)
		return ok
	}
	withExp := fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q,"exp":%d}]}`, xOld, t0.Unix()+600)

	answer = withExp
	s.Refresh(t.Context())
	if !verified(old) {
		t.Fatal("a listed key in its window refused")
	}
	clock = t0.Add(30 * time.Minute) // past exp, before the next fetch
	if verified(old) {
		t.Error("a key past its exp verified before the directory was read again")
	}
	for _, c := range []struct {
		answer string
		after  time.Duration
	}{{`{"keys":[]}`, 5 * time.Minute}, {"gone", 5 * time.Minute}, {withExp, 48 * time.Hour}} {
		clock = t0
		answer = withExp
		s.Refresh(t.Context())
		clock = t0.Add(c.after)
		answer = c.answer
		s.Refresh(t.Context())
		if verified(old) {
			t.Errorf("%s after %v: the withdrawn key still verifies", c.answer, c.after)
		}
	}

	// An outage keeps the keys for a while, not for ever.
	clock = t0
	answer = fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q}]}`, xOld)
	s.Refresh(t.Context())
	answer = "down"
	clock = t0.Add(2 * time.Hour)
	s.Refresh(t.Context())
	if !verified(old) {
		t.Error("a short outage dropped the agent's keys")
	}
	clock = t0.Add(maxStale + time.Hour)
	s.Refresh(t.Context())
	if verified(old) {
		t.Error("keys kept past maxStale while the directory is down")
	}

	// A rotation: the new key verifies, the old one no longer.
	answer = fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q}]}`, xNew)
	s.Refresh(t.Context())
	if verified(old) || !verified(rotated) {
		t.Error("rotation: the old key verifies or the new one doesn't")
	}
}
