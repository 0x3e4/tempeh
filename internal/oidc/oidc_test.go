package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeIdP is an OpenID Connect provider for the tests: discovery, a key
// set and a token endpoint that hands out whatever token mint makes.
type fakeIdP struct {
	srv       *httptest.Server
	rsaKey    *rsa.PrivateKey
	ecKey     *ecdsa.PrivateKey
	edKey     ed25519.PrivateKey
	kids      []string // published
	issuer    string   // the configured issuer
	says      string   // what discovery says it is; "" is issuer
	mint      func(form url.Values) string
	keyFetch  atomic.Int32
	lastForm  url.Values
	lastBasic [2]string
}

func newIdP(t *testing.T) *fakeIdP {
	t.Helper()
	f := &fakeIdP{kids: []string{"rsa", "ec", "ed"}}
	f.rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	f.ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, f.edKey, _ = ed25519.GenerateKey(rand.Reader)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /app/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		says := f.says
		if says == "" {
			says = f.issuer
		}
		json.NewEncoder(w).Encode(map[string]string{"issuer": says, "authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/keys"})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		f.keyFetch.Add(1)
		b := func(v []byte) string { return base64.RawURLEncoding.EncodeToString(v) }
		var keys []map[string]string
		for _, kid := range f.kids {
			switch kid {
			case "rsa":
				keys = append(keys, map[string]string{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
					"n": b(f.rsaKey.N.Bytes()), "e": b(big.NewInt(int64(f.rsaKey.E)).Bytes())})
			case "ec":
				pub, _ := f.ecKey.PublicKey.Bytes()
				keys = append(keys, map[string]string{"kty": "EC", "kid": kid, "crv": "P-256", "x": b(pub[1:33]), "y": b(pub[33:])})
			case "ed":
				keys = append(keys, map[string]string{"kty": "OKP", "kid": kid, "crv": "Ed25519", "x": b(f.edKey.Public().(ed25519.PublicKey))})
			case "bare":
				keys = append(keys, map[string]string{"kty": "RSA", "n": b(f.rsaKey.N.Bytes()), "e": b(big.NewInt(int64(f.rsaKey.E)).Bytes())})
			case "enc":
				keys = append(keys, map[string]string{"kty": "RSA", "kid": kid, "use": "enc", "n": b(f.rsaKey.N.Bytes()), "e": "AQAB"})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.lastForm = r.PostForm
		f.lastBasic[0], f.lastBasic[1], _ = r.BasicAuth()
		json.NewEncoder(w).Encode(map[string]string{"id_token": f.mint(r.PostForm), "token_type": "Bearer"})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	f.issuer = f.srv.URL + "/app/"
	return f
}

// sign makes a JWS with alg and kid over claims, with the matching key.
func (f *fakeIdP) sign(alg, kid string, claims map[string]any) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	hdr := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		hdr["kid"] = kid
	}
	signed := enc(hdr) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signed))
	var sig []byte
	switch alg {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, f.rsaKey, crypto.SHA256, sum[:])
	case "PS256":
		sig, _ = rsa.SignPSS(rand.Reader, f.rsaKey, crypto.SHA256, sum[:], nil)
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, f.ecKey, sum[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "EdDSA":
		sig = ed25519.Sign(f.edKey, []byte(signed))
	case "HS256":
		m := hmac.New(sha256.New, []byte("secret"))
		m.Write([]byte(signed))
		sig = m.Sum(nil)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fakeIdP) claims(nonce string) map[string]any {
	now := time.Now()
	return map[string]any{"iss": f.issuer, "aud": "tempeh", "sub": "u-1", "nonce": nonce,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"preferred_username": "alice", "email": "alice@example.com", "email_verified": true,
		"groups": []string{"soc", "staff"}}
}

func (f *fakeIdP) provider(secret string) *Provider {
	return New(Config{Issuer: f.issuer, ClientID: "tempeh", ClientSecret: secret,
		RedirectURL: "https://tempeh.example.com/auth/callback", Scopes: []string{"email", "groups"}}, f.srv.Client())
}

func TestSignIn(t *testing.T) {
	f := newIdP(t)
	p := f.provider("s3cr:et")
	s := NewStart()
	u, err := p.AuthURL(t.Context(), s, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(u)
	sum := sha256.Sum256([]byte(s.Verifier))
	if q.Query().Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) || q.Query().Get("code_challenge_method") != "S256" ||
		q.Query().Get("scope") != "openid email groups" || q.Query().Get("login_hint") != "alice@example.com" || q.Query().Get("state") != s.State || q.Query().Get("nonce") != s.Nonce {
		t.Fatalf("auth url %s", u)
	}
	for _, alg := range []string{"RS256", "PS256", "ES256", "EdDSA"} {
		kid := map[string]string{"RS256": "rsa", "PS256": "", "ES256": "ec", "EdDSA": "ed"}[alg]
		f.kids = []string{"rsa", "ec", "ed"}
		if alg == "PS256" {
			f.kids = []string{"bare"} // one key, no kid, no alg: a token without kid uses it
		}
		p = f.provider("s3cr:et") // a fresh key cache
		f.mint = func(url.Values) string { return f.sign(alg, kid, f.claims(s.Nonce)) }
		id, err := p.Exchange(t.Context(), "the-code", s)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if id.User != "alice" || id.Email != "alice@example.com" || id.Subject != "u-1" || !slices.Equal(id.Groups, []string{"soc", "staff"}) {
			t.Fatalf("%s: %+v", alg, id)
		}
	}
	if f.lastForm.Get("code_verifier") != s.Verifier || f.lastForm.Get("code") != "the-code" || f.lastForm.Get("client_id") != "" ||
		f.lastBasic != [2]string{"tempeh", "s3cr%3Aet"} {
		t.Fatalf("token request %v, basic %v", f.lastForm, f.lastBasic)
	}
}

func TestRejected(t *testing.T) {
	f := newIdP(t)
	s := NewStart()
	good := func() map[string]any { return f.claims(s.Nonce) }
	with := func(k string, v any) map[string]any { c := good(); c[k] = v; return c }
	without := func(k string) map[string]any { c := good(); delete(c, k); return c }
	cases := map[string]func() string{
		"alg none":         func() string { return strings.TrimSuffix(f.sign("none", "rsa", good()), ".") + "." },
		"hmac":             func() string { return f.sign("HS256", "rsa", good()) },
		"alg of other key": func() string { return f.sign("ES256", "rsa", good()) },
		"other nonce":      func() string { return f.sign("RS256", "rsa", with("nonce", "x")) },
		"no nonce":         func() string { return f.sign("RS256", "rsa", without("nonce")) },
		"other audience":   func() string { return f.sign("RS256", "rsa", with("aud", "someone-else")) },
		"other azp":        func() string { return f.sign("RS256", "rsa", with("azp", "someone-else")) },
		"two aud, no azp":  func() string { return f.sign("RS256", "rsa", with("aud", []string{"tempeh", "other"})) },
		"other issuer":     func() string { return f.sign("RS256", "rsa", with("iss", "https://evil.example/")) },
		"expired":          func() string { return f.sign("RS256", "rsa", with("exp", time.Now().Add(-time.Hour).Unix())) },
		"no exp":           func() string { return f.sign("RS256", "rsa", without("exp")) },
		"from the future":  func() string { return f.sign("RS256", "rsa", with("iat", time.Now().Add(time.Hour).Unix())) },
		"no subject":       func() string { return f.sign("RS256", "rsa", without("sub")) },
		"unknown kid":      func() string { return f.sign("RS256", "gone", good()) },
		"encryption key":   func() string { return f.sign("RS256", "enc", good()) },
		"tampered": func() string {
			tok := f.sign("RS256", "rsa", good())
			parts := strings.Split(tok, ".")
			c := good()
			c["groups"] = []string{"tempeh-admins"}
			b, _ := json.Marshal(c)
			return parts[0] + "." + base64.RawURLEncoding.EncodeToString(b) + "." + parts[2]
		},
		"not a jws": func() string { return "abc" },
	}
	f.kids = []string{"rsa", "ec", "ed", "enc"}
	for name, mint := range cases {
		f.mint = func(url.Values) string { return mint() }
		if id, err := f.provider("").Exchange(t.Context(), "c", s); err == nil {
			t.Errorf("%s: accepted %+v", name, id)
		}
	}
}

func TestIdentityClaims(t *testing.T) {
	f := newIdP(t)
	s := NewStart()
	p := New(Config{Issuer: f.issuer, ClientID: "tempeh", UserClaim: "upn", GroupsClaim: "roles"}, f.srv.Client())
	c := f.claims(s.Nonce)
	c["email_verified"] = false // an address nobody confirmed names nobody
	c["roles"] = "admins"       // one group as a string
	c["upn"] = "alice@corp.example"
	f.mint = func(url.Values) string { return f.sign("RS256", "rsa", c) }
	id, err := p.Exchange(t.Context(), "c", s)
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "" || id.User != "alice@corp.example" || !slices.Equal(id.Groups, []string{"admins"}) {
		t.Fatalf("%+v", id)
	}
	if f.lastForm.Get("client_id") != "tempeh" || f.lastBasic[0] != "" {
		t.Fatalf("a public client sends its id in the form: %v %v", f.lastForm, f.lastBasic)
	}
}

func TestDiscoveryAndRotation(t *testing.T) {
	f := newIdP(t)
	s := NewStart()
	f.says = "https://someone-else.example/"
	if _, err := f.provider("").AuthURL(t.Context(), s, ""); err == nil || !strings.Contains(err.Error(), "must match") {
		t.Fatalf("issuer mismatch: %v", err)
	}
	f.says = ""
	p := f.provider("")
	f.kids = []string{"ec"}
	f.mint = func(url.Values) string { return f.sign("ES256", "ec", f.claims(s.Nonce)) }
	if _, err := p.Exchange(t.Context(), "c", s); err != nil {
		t.Fatal(err)
	}
	// The provider rotates to a new key: the unknown kid makes tempeh
	// fetch the set again, once.
	f.kids = []string{"ed"}
	p.mu.Lock()
	p.keysTry = time.Time{}
	p.mu.Unlock()
	f.mint = func(url.Values) string { return f.sign("EdDSA", "ed", f.claims(s.Nonce)) }
	before := f.keyFetch.Load()
	if _, err := p.Exchange(t.Context(), "c", s); err != nil {
		t.Fatal(err)
	}
	if f.keyFetch.Load() != before+1 {
		t.Fatalf("key fetches %d -> %d", before, f.keyFetch.Load())
	}
	// An unknown kid right after a fetch does not fetch again.
	f.mint = func(url.Values) string { return f.sign("RS256", "rsa", f.claims(s.Nonce)) }
	before = f.keyFetch.Load()
	if _, err := p.Exchange(t.Context(), "c", s); err == nil || f.keyFetch.Load() != before {
		t.Fatalf("unknown kid: %v, fetches %d -> %d", err, before, f.keyFetch.Load())
	}
}
