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
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// A service hosted elsewhere: it says which Host it got and sends redirects
// to its own name.
func hostedService(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var robots []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			mu.Lock()
			robots = append(robots, r.Host)
			mu.Unlock()
			io.WriteString(w, "User-agent: *\nDisallow:\n")
		case "/login":
			http.Redirect(w, r, "http://"+r.Host+"/welcome?x=1", http.StatusFound)
		default:
			io.WriteString(w, "hosted "+r.Host)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), robots...)
	}
}

func (h *harness) askHost(host, path string) (*http.Response, string) {
	h.t.Helper()
	req, _ := http.NewRequest("GET", h.front.URL+path, nil)
	req.Host = host
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept-Language", "de")
	client := *h.front.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestRoutes(t *testing.T) {
	ext, _ := hostedService(t)
	extHost := strings.TrimPrefix(ext.URL, "http://")
	h := newHarness(t, `routes:
  keeps.example.com: {upstream: `+ext.URL+`}
  "*.hosted.example.com": {upstream: `+ext.URL+`, host: upstream}
  named.example.com: {upstream: `+ext.URL+`, host: site.vendor.example}
`)
	for host, want := range map[string]string{
		"keeps.example.com":        "hosted keeps.example.com",
		"KEEPS.example.com.:8443":  "hosted KEEPS.example.com.:8443", // as a virtual host sees it
		"a.hosted.example.com":     "hosted " + extHost,
		"b.a.hosted.example.com":   "hosted " + extHost,
		"named.example.com":        "hosted site.vendor.example",
		"hosted.example.com":       "hello", // *.domain is the subdomains
		"other.example.com":        "hello",
		"evilkeeps.example.com":    "hello",
		"keeps.example.com.evil.x": "hello",
	} {
		if _, body := h.askHost(host, "/page"); body != want {
			t.Errorf("Host %q: %q, want %q", host, body, want)
		}
	}
}

// A redirect to the name the upstream was sent comes back to the client's.
func TestRouteRedirects(t *testing.T) {
	ext, _ := hostedService(t)
	h := newHarness(t, `routes:
  app.example.com: {upstream: `+ext.URL+`, host: upstream}
`)
	resp, _ := h.askHost("app.example.com", "/login")
	if got := resp.Header.Get("Location"); got != "http://app.example.com/welcome?x=1" {
		t.Errorf("Location %q", got)
	}
}

func TestRouteRobots(t *testing.T) {
	ext, asked := hostedService(t)
	h := newHarness(t, `robots: {enabled: true}
routes:
  app.example.com: {upstream: `+ext.URL+`, host: upstream}
`)
	u := h.srv.upstreamAt("app.example.com", "/robots.txt")
	f, err := u.robots(t.Context(), u.sendHost("app.example.com"))
	if err != nil || f == nil {
		t.Fatalf("robots: %v %v", f, err)
	}
	if got := asked(); len(got) != 1 || got[0] != strings.TrimPrefix(ext.URL, "http://") {
		t.Errorf("robots.txt asked as %v", got)
	}
	if h.srv.upstreamAt("other.example.com", "/robots.txt") != h.srv.upstream {
		t.Error("another host left the main upstream")
	}
}

func TestSaved(t *testing.T) {
	h := newHarness(t, "")
	browser := map[string]string{"User-Agent": browserUA, "Accept-Language": "de"}
	_, ev := h.get("/page", browser)
	if ev.Saved || ev.ResponseBytes != int64(len("hello")) {
		t.Errorf("forwarded: saved %v, %d bytes", ev.Saved, ev.ResponseBytes)
	}
	// Nothing to go by yet: the request counts, its size doesn't.
	_, ev = h.get("/.env", map[string]string{"User-Agent": "sqlmap/1.8.2#stable (https://sqlmap.org)"})
	if ev.Decision.Action != "block" || !ev.Saved || ev.SavedBytes != 0 {
		t.Fatalf("first refusal: %s, saved %v, %d bytes", ev.Decision.Action, ev.Saved, ev.SavedBytes)
	}
	// What the host answers paths it doesn't know prices the next one.
	var size int64
	for range 4 {
		_, e := h.get("/missing", browser)
		size = e.ResponseBytes
	}
	hits := h.hits.Load()
	_, ev = h.get("/.env", map[string]string{"User-Agent": "sqlmap/1.8.2#stable (https://sqlmap.org)"})
	if !ev.Saved || ev.SavedBytes != size || size == 0 {
		t.Errorf("refusal: saved %v, %d bytes, want %d", ev.Saved, ev.SavedBytes, size)
	}
	if h.hits.Load() != hits {
		t.Error("a request counted as saved reached the upstream")
	}
}

// One certificate of each kind, served by name.
func TestUpstreamTLSVerify(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	trusted := x509.NewCertPool()
	certs := map[string]tls.Certificate{}
	mint := func(sni, name string, from, until time.Time, trust bool) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
			DNSNames: []string{name}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: from, NotAfter: until, IsCA: true,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(der)
		if trust {
			trusted.AddCert(leaf)
		}
		certs[sni] = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	}
	mint("good.example.com", "good.example.com", now.Add(-day), now.Add(day), true)
	mint("expired.example.com", "expired.example.com", now.Add(-2*day), now.Add(-day), true)
	mint("future.example.com", "future.example.com", now.Add(day), now.Add(2*day), true)
	mint("wrong.example.com", "another.example.com", now.Add(-day), now.Add(day), true)
	mint("expiredwrong.example.com", "another.example.com", now.Add(-2*day), now.Add(-day), true)
	mint("stranger.example.com", "stranger.example.com", now.Add(-day), now.Add(day), false)
	mint("oldstranger.example.com", "oldstranger.example.com", now.Add(-2*day), now.Add(-day), false)

	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	up.Config.ErrorLog = nil
	up.TLS = &tls.Config{GetCertificate: func(c *tls.ClientHelloInfo) (*tls.Certificate, error) {
		cert := certs[c.ServerName]
		return &cert, nil
	}}
	up.StartTLS()
	defer up.Close()
	target, _ := url.Parse(up.URL)

	want := map[string]map[string]bool{
		config.TLSVerifyFull:         {"good": true},
		config.TLSVerifyIgnoreExpiry: {"good": true, "expired": true}, // the chain and the name still count
		config.TLSVerifyOff: {"good": true, "expired": true, "future": true, "wrong": true, "expiredwrong": true,
			"stranger": true, "oldstranger": true},
	}
	for verify, passes := range want {
		client := &http.Client{Transport: upstreamTransport(target, true, verify, false, trusted, nil, 0)}
		for _, name := range []string{"good", "expired", "future", "wrong", "expiredwrong", "stranger", "oldstranger"} {
			req, _ := http.NewRequest("GET", up.URL+"/", nil)
			req.Host = name + ".example.com"
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
			}
			if (err == nil) != passes[name] {
				t.Errorf("%s, %s certificate: %v", verify, name, err)
			}
		}
	}
}

// Without a name in the handshake (an upstream by address), ignore_expiry
// still checks the address against the certificate.
func TestIgnoreExpiryByAddress(t *testing.T) {
	now := time.Now()
	serve := func(ip net.IP) (*httptest.Server, *x509.CertPool) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "upstream"},
			IPAddresses: []net.IP{ip}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-24 * time.Hour), IsCA: true,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		leaf, _ := x509.ParseCertificate(der)
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		up := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		up.Config.ErrorLog = nil
		up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		up.StartTLS()
		t.Cleanup(up.Close)
		return up, roots
	}
	for ip, ok := range map[string]bool{"127.0.0.1": true, "192.0.2.1": false} {
		up, roots := serve(net.ParseIP(ip))
		target, _ := url.Parse(up.URL)
		client := &http.Client{Transport: upstreamTransport(target, false, config.TLSVerifyIgnoreExpiry, false, roots, nil, 0)}
		resp, err := client.Get(up.URL)
		if err == nil {
			resp.Body.Close()
		}
		if (err == nil) != ok {
			t.Errorf("certificate for %s: %v", ip, err)
		}
	}
}

// Each handshake with the upstream is noted as a link to its address,
// whichever check its certificate gets, with its key exchange.
func TestUpstreamLinks(t *testing.T) {
	for _, verify := range []string{config.TLSVerifyFull, config.TLSVerifyIgnoreExpiry, config.TLSVerifyOff} {
		up := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		roots := x509.NewCertPool()
		roots.AddCert(up.Certificate())
		target, _ := url.Parse(up.URL)
		// The registry is the process's: a test before may have had an
		// upstream on this port too, so one more handshake is counted.
		linkOf := func() *tlslink.Link {
			for _, l := range tlslink.Default.List() {
				if l.Kind == tlslink.Upstream && l.Target == target.Host {
					return &l
				}
			}
			return nil
		}
		var before uint64
		if l := linkOf(); l != nil {
			before = l.Handshakes
		}
		tr := upstreamTransport(target, false, verify, false, roots, nil, 0)
		resp, err := (&http.Client{Transport: tr}).Get(up.URL)
		if err != nil {
			t.Fatalf("%s: %v", verify, err)
		}
		resp.Body.Close()
		up.Close()
		link := linkOf()
		if link == nil || link.Version != "1.3" || link.Group != "X25519MLKEM768" || !link.PQ || link.Handshakes != before+1 {
			t.Errorf("%s: %+v, %d handshakes before", verify, link, before)
		}
	}
	// In the metrics, each with its kind and target.
	tlslink.Default.Observe(tlslink.Redis, "redis\"x:6379", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519})
	var metrics strings.Builder
	newHarness(t, "").srv.WriteMetrics(&metrics)
	if !strings.Contains(metrics.String(), `tempeh_tls_link_post_quantum{kind="redis",target="redis\"x:6379"} 0`) {
		t.Errorf("metrics:\n%s", metrics.String())
	}
}
