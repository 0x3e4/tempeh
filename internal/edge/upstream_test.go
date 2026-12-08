package edge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// siteCert is a self-signed certificate for name.
func siteCert(t *testing.T, name string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},

		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// An upstream with a certificate per site, like nginx with listen 443 ssl:
// tempeh asks for the request's host in the handshake and checks the
// certificate against it.
func TestUpstreamSNIFromHost(t *testing.T) {
	roots := x509.NewCertPool()
	certs := map[string]tls.Certificate{}
	for _, name := range []string{"a.example.com", "b.example.com", "default.example.com"} {
		c, leaf := siteCert(t, name)
		certs[name] = c
		roots.AddCert(leaf)
	}
	var mu sync.Mutex
	var asked []string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.TLS.ServerName+" "+r.Host)
	}))
	up.TLS = &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		asked = append(asked, h.ServerName)
		mu.Unlock()
		c, ok := certs[h.ServerName]
		if !ok {
			c = certs["default.example.com"]
		}
		return &c, nil
	}}
	up.StartTLS()
	defer up.Close()

	target, _ := url.Parse(up.URL) // https://127.0.0.1:port
	client := &http.Client{Transport: upstreamTransport(target, true, "full", false, roots, nil, 0)}
	// The system's roots, as in production: the same transport without the
	// test's pool must still speak HTTP/1.1 to an upstream offering HTTP/2.
	plain := upstreamTransport(target, true, "full", false, nil, nil, 0).(siteNames).next.(*http.Transport)
	if p := plain.TLSClientConfig.NextProtos; len(p) != 0 {
		t.Errorf("offers %v", p)
	}
	get := func(host string) (string, error) {
		req, _ := http.NewRequest("GET", up.URL+"/", nil)
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), nil
	}

	for host, want := range map[string]string{
		"a.example.com":      "a.example.com a.example.com",
		"B.Example.com.:443": "b.example.com B.Example.com.:443",
	} {
		got, err := get(host)
		if err != nil || got != want {
			t.Errorf("Host %q: got %q, %v; want %q", host, got, err, want)
		}
	}
	// A name the upstream has no certificate for fails verification.
	if _, err := get("unknown.example.com"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("unknown host: %v, want a certificate error", err)
	}
	// No usable name: not sent at all.
	if _, err := get("bad host"); err == nil {
		t.Error("request with an invalid Host was sent")
	}
	// Connections are pooled per site: a second request for a reuses one.
	mu.Lock()
	n := len(asked)
	mu.Unlock()
	if _, err := get("a.example.com"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != n {
		t.Errorf("second request for a.example.com made a new handshake: %v", asked)
	}
}
