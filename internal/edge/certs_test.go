package edge

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/certs"
	"github.com/0x3e4/tempeh/internal/config"
)

// writeSelfSigned writes a generated certificate for localhost and its key
// to dir.
func writeSelfSigned(t *testing.T, dir string) (cert, key string) {
	t.Helper()
	c, err := SelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestCertificates(t *testing.T) {
	cert, key := writeSelfSigned(t, t.TempDir())
	h := newHarness(t, "listen: {https: \":0\"}\ntls: {certificates: [{cert: "+cert+", key: "+key+"}]}\n")
	if h.srv.Certs == nil {
		t.Fatal("no certificate store with listen.https")
	}
	metrics := func() string {
		var b bytes.Buffer
		h.srv.WriteMetrics(&b)
		return b.String()
	}
	want := `tempeh_tls_certificate_expiry_seconds{name="localhost",path="` + cert + `"}`
	if !strings.Contains(metrics(), want) {
		t.Errorf("metrics lack %s", want)
	}

	// A reload naming a missing file fails and keeps the certificate.
	f := filepath.Join(t.TempDir(), "tempeh.yaml")
	if err := os.WriteFile(f, []byte("tls: {cert: /nonexistent.crt, key: /nonexistent.key}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fresh, err := config.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.ReloadCertificates(fresh); err == nil {
		t.Error("a reload with a missing certificate succeeded")
	}
	if !strings.Contains(metrics(), want) {
		t.Error("the certificate is gone after a failed reload")
	}
}

// The demo setup: HTTPS with a generated certificate and nothing else.
func TestSelfSignedStarts(t *testing.T) {
	h := newHarness(t, "listen: {https: \":0\"}\ntls: {self_signed: true}\n")
	c, err := h.srv.Certs.GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
	if err != nil || c == nil || c.Leaf == nil || c.Leaf.DNSNames[0] != "localhost" {
		t.Fatalf("self-signed certificate: %v %+v", err, c)
	}
	var b bytes.Buffer
	h.srv.WriteMetrics(&b)
	if !strings.Contains(b.String(), `tempeh_tls_certificate_expiry_seconds{name="localhost"`) {
		t.Error("the generated certificate is not in the metrics")
	}
}

// A certificate whose leaf was never parsed is served as the fallback.
func TestStaticWithoutLeaf(t *testing.T) {
	c, err := SelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	c.Leaf = nil
	s := certs.Static(c, nil)
	if got, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"}); err != nil || got == nil || got.Leaf == nil {
		t.Fatalf("got %+v, %v", got, err)
	}
}
