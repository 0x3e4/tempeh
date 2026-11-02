package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// issue writes a self-signed certificate for names that expires at
// notAfter, and its key, to cert and key.
func issue(t *testing.T, cert, key string, notAfter time.Time, useRSA bool, names ...string) {
	t.Helper()
	var priv crypto.Signer
	var err error
	if useRSA {
		priv, err = rsa.GenerateKey(rand.Reader, 1024) // small: only the key type matters
	} else {
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     names,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	for path, block := range map[string]*pem.Block{cert: {Type: "CERTIFICATE", Bytes: der}, key: {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if path == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// pair issues a certificate into dir/name.{crt,key}.
func pair(t *testing.T, dir, name string, notAfter time.Time, names ...string) Pair {
	p := Pair{Cert: filepath.Join(dir, name+".crt"), Key: filepath.Join(dir, name+".key")}
	issue(t, p.Cert, p.Key, notAfter, false, names...)
	return p
}

// served is the first name of the certificate a client asking for sni gets.
func served(t *testing.T, s *Store, sni string) string {
	t.Helper()
	c, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: sni,
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256}})
	if err != nil {
		t.Fatal(err)
	}
	return c.Leaf.DNSNames[0]
}

// touch moves a file's modification time forward, as a renewal does.
func touch(t *testing.T, path string) {
	t.Helper()
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
}

func TestPicksByName(t *testing.T) {
	dir := t.TempDir()
	year := time.Now().AddDate(1, 0, 0)
	def := pair(t, dir, "default", year, "default.example.com")
	a := pair(t, dir, "a", year, "a.example.com", "www.a.example.com")
	wild := pair(t, dir, "wild", year, "*.b.example.com")
	s, err := New(def, []Pair{a, wild}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for sni, want := range map[string]string{
		"a.example.com":        "a.example.com",
		"WWW.A.example.com.":   "a.example.com",
		"shop.b.example.com":   "*.b.example.com",
		"b.example.com":        "default.example.com", // a wildcard covers one label only
		"x.shop.b.example.com": "default.example.com",
		"":                     "default.example.com", // no SNI: by address
		"unknown.example.org":  "default.example.com",
		"default.example.com":  "default.example.com",
	} {
		if got := served(t, s, sni); got != want {
			t.Errorf("%q: got %s, want %s", sni, got, want)
		}
	}

	// Covers names what the certificates are for, not the fallback's reach.
	for name, want := range map[string]bool{"a.example.com": true, "WWW.A.example.com.": true, "shop.b.example.com": true,
		"b.example.com": false, "unknown.example.org": false, "default.example.com": true, "": false} {
		if s.Covers(name) != want {
			t.Errorf("Covers(%q) = %v", name, !want)
		}
	}

	// Without tls.cert the first certificate is the default.
	s, err = New(Pair{}, []Pair{a, wild}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := served(t, s, "unknown.example.org"); got != "a.example.com" {
		t.Errorf("fallback: got %s", got)
	}
}

func TestNewestAndSupported(t *testing.T) {
	dir := t.TempDir()
	old := pair(t, dir, "old", time.Now().AddDate(0, 1, 0), "a.example.com")
	newer := pair(t, dir, "new", time.Now().AddDate(0, 3, 0), "a.example.com")
	rsaPair := Pair{Cert: filepath.Join(dir, "rsa.crt"), Key: filepath.Join(dir, "rsa.key")}
	issue(t, rsaPair.Cert, rsaPair.Key, time.Now().AddDate(0, 2, 0), true, "a.example.com")
	s, err := New(Pair{}, []Pair{old, newer, rsaPair}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.com",
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256}})
	if !c.Leaf.NotAfter.Equal(s.Certs()[1].NotAfter) {
		t.Errorf("got the certificate expiring %v, want the newest", c.Leaf.NotAfter)
	}
	// A client that only signs with RSA gets the RSA one.
	c, _ = s.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.com",
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.PSSWithSHA256}})
	if _, ok := c.PrivateKey.(*rsa.PrivateKey); !ok {
		t.Errorf("an RSA-only client got %T", c.PrivateKey)
	}
}

// certbot keeps live/<name>/{fullchain,privkey}.pem as links into
// archive/<name>/ and points them at new files on renewal.
func TestCertbotDirAndRenewal(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "live")
	year := time.Now().AddDate(1, 0, 0)
	link := func(name string, n int) {
		for _, f := range []string{DirCert, DirKey} {
			l := filepath.Join(live, name, f)
			_ = os.Remove(l)
			target := filepath.Join("..", "..", "archive", name, f[:len(f)-4]+string(rune('0'+n))+".pem")
			if err := os.Symlink(target, l); err != nil {
				t.Fatal(err)
			}
		}
	}
	issueArchived := func(name string, n int, notAfter time.Time) {
		a := filepath.Join(root, "archive", name)
		issue(t, filepath.Join(a, "fullchain"+string(rune('0'+n))+".pem"), filepath.Join(a, "privkey"+string(rune('0'+n))+".pem"), notAfter, false, name)
	}
	for _, name := range []string{"a.example.com", "b.example.com"} {
		issueArchived(name, 1, year)
		if err := os.MkdirAll(filepath.Join(live, name), 0o755); err != nil {
			t.Fatal(err)
		}
		link(name, 1)
	}
	if err := os.WriteFile(filepath.Join(live, "README"), []byte("certbot"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(live, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}

	s, err := New(Pair{}, nil, live, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s.Certs()); n != 2 {
		t.Fatalf("loaded %d certificates, want 2", n)
	}
	if got := served(t, s, "b.example.com"); got != "b.example.com" {
		t.Errorf("b: got %s", got)
	}

	// Renewal: new files in the archive, the links point at them.
	renewed := time.Now().AddDate(0, 6, 0).Truncate(time.Second)
	issueArchived("b.example.com", 2, renewed)
	link("b.example.com", 2)
	s.Refresh()
	if got := s.Certs()[1].NotAfter; !got.Equal(renewed) {
		t.Errorf("after renewal b expires %v, want %v", got, renewed)
	}

	// A new site shows up on the next Refresh.
	issueArchived("c.example.com", 1, year)
	if err := os.MkdirAll(filepath.Join(live, "c.example.com"), 0o755); err != nil {
		t.Fatal(err)
	}
	link("c.example.com", 1)
	s.Refresh()
	if got := served(t, s, "c.example.com"); got != "c.example.com" {
		t.Errorf("new site: got %s", got)
	}
}

func TestHalfWrittenRenewalKeepsOld(t *testing.T) {
	dir := t.TempDir()
	first := time.Now().AddDate(0, 1, 0).Truncate(time.Second)
	p := pair(t, dir, "a", first, "a.example.com")
	s, err := New(Pair{}, []Pair{p}, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	// The new chain is in, its key is not yet: they don't match.
	second := time.Now().AddDate(0, 4, 0).Truncate(time.Second)
	newKey := filepath.Join(dir, "next.key")
	issue(t, p.Cert, newKey, second, false, "a.example.com")
	touch(t, p.Cert)
	s.Refresh()
	if got := s.Certs()[0].NotAfter; !got.Equal(first) {
		t.Fatalf("half-written renewal: serving %v, want the old %v", got, first)
	}

	// The key arrives; the next Refresh takes both.
	if err := os.Rename(newKey, p.Key); err != nil {
		t.Fatal(err)
	}
	touch(t, p.Key)
	s.Refresh()
	if got := s.Certs()[0].NotAfter; !got.Equal(second) {
		t.Errorf("after the key arrived: serving %v, want %v", got, second)
	}
}

func TestErrors(t *testing.T) {
	dir := t.TempDir()
	good := pair(t, dir, "good", time.Now().AddDate(1, 0, 0), "a.example.com")
	missing := Pair{Cert: filepath.Join(dir, "nope.crt"), Key: filepath.Join(dir, "nope.key")}
	if _, err := New(Pair{}, []Pair{good, missing}, "", nil); err == nil {
		t.Error("a missing pair loaded")
	}
	if _, err := New(Pair{}, nil, t.TempDir(), nil); err == nil {
		t.Error("an empty directory served nothing without an error")
	}
	if _, err := New(Pair{}, nil, filepath.Join(dir, "absent"), nil); err == nil {
		t.Error("a missing directory loaded")
	}

	// A reload naming a bad pair keeps what is served.
	s, err := New(Pair{}, []Pair{good}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Configure(Pair{}, []Pair{missing}, ""); err == nil {
		t.Error("Configure took a missing pair")
	}
	if got := served(t, s, "a.example.com"); got != "a.example.com" {
		t.Errorf("after a failed Configure: got %s", got)
	}
	s.Refresh() // still the old list
	if n := len(s.Certs()); n != 1 {
		t.Errorf("after a failed Configure and Refresh: %d certificates", n)
	}
}

// A real handshake picks the certificate by SNI.
func TestHandshake(t *testing.T) {
	dir := t.TempDir()
	year := time.Now().AddDate(1, 0, 0)
	s, err := New(pair(t, dir, "a", year, "a.example.com"), []Pair{pair(t, dir, "b", year, "b.example.com")}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.example.com", "b.example.com"} {
		c, srv := net.Pipe()
		go func() {
			conn := tls.Server(srv, &tls.Config{GetCertificate: s.GetCertificate})
			_ = conn.Handshake()
			srv.Close() // not conn.Close: its close_notify would wait on the pipe
		}()
		conn := tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true})
		if err := conn.Handshake(); err != nil {
			t.Fatal(err)
		}
		if got := conn.ConnectionState().PeerCertificates[0].DNSNames[0]; got != name {
			t.Errorf("asked for %s, got %s", name, got)
		}
		c.Close()
	}
}
