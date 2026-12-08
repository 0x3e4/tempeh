package edge

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/certs"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/state"
)

// The names of tls.require_post_quantum: exact, under a *.domain, or all
// of them with "*", a connection without a name only then.
func TestPQHostsRequired(t *testing.T) {
	var p pqHosts
	if p.required("a.example.com") {
		t.Error("none set")
	}
	p.set([]string{"secure.example.com", "*.bank.example"})
	for sni, want := range map[string]bool{"secure.example.com": true, "SECURE.example.com.": true, "x.bank.example": true,
		"bank.example": false, "other.example.com": false, "": false} {
		if p.required(sni) != want {
			t.Errorf("%q: %v", sni, !want)
		}
	}
	p.set([]string{"*"})
	if !p.required("") || !p.required("any.example") {
		t.Error("* takes every name and none")
	}
	// A hello can meet it with TLS 1.3 and one of the groups only.
	for _, c := range []struct {
		versions []uint16
		curves   []tls.CurveID
		want     bool
	}{
		{[]uint16{tls.VersionTLS13, tls.VersionTLS12}, []tls.CurveID{tls.X25519, tls.X25519MLKEM768}, true},
		{[]uint16{tls.VersionTLS12}, []tls.CurveID{tls.X25519MLKEM768}, false},
		{[]uint16{tls.VersionTLS13}, []tls.CurveID{tls.X25519, tls.CurveID(0x6399)}, false}, // the Kyber draft
	} {
		if got := offersPostQuantum(&tls.ClientHelloInfo{SupportedVersions: c.versions, SupportedCurves: c.curves}); got != c.want {
			t.Errorf("%v %v: %v", c.versions, c.curves, got)
		}
	}
}

// A host of tls.require_post_quantum takes a client that agrees a
// post-quantum key exchange and refuses a classical one in the handshake,
// before its request; other hosts take both. A reload changes the list.
func TestRequirePostQuantum(t *testing.T) {
	h := newHarness(t, "")
	ts := httptest.NewUnstartedServer(h.srv)
	ln, err := listenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := SelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Certs = certs.Static(cert, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.srv.pq.set([]string{"secure.example.com"})
	ts.Listener = h.srv.tlsListener(ts.Config, captureListener{Listener: ln})
	ts.Config.ConnContext = connContext
	ts.Config.ErrorLog = nil
	ts.Start()
	defer ts.Close()

	get := func(name string, c *tls.Config) error {
		t.Helper()
		c.InsecureSkipVerify, c.ServerName = true, name
		tr := &http.Transport{TLSClientConfig: c, ForceAttemptHTTP2: true}
		defer tr.CloseIdleConnections()
		req, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/", nil)
		req.Host = name
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	classical := func() *tls.Config { return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}} }

	if err := get("secure.example.com", &tls.Config{}); err != nil {
		t.Errorf("post-quantum client refused: %v", err)
	}
	if err := get("secure.example.com", classical()); err == nil {
		t.Error("classical client let in")
	}
	if err := get("secure.example.com", &tls.Config{MaxVersion: tls.VersionTLS12}); err == nil {
		t.Error("TLS 1.2 client let in")
	}
	if err := get("other.example.com", classical()); err != nil {
		t.Errorf("a host that requires nothing refused: %v", err)
	}
	// A classical connection made for another name, reused for this one
	// as a browser coalesces them: 421, to ask again on its own.
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "other.example.com",
		CurvePreferences: []tls.CurveID{tls.X25519}}, ForceAttemptHTTP2: true}
	req, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/", nil)
	req.Host = "secure.example.com"
	req.Header.Set("User-Agent", browserUA)
	h.lastHdr = nil
	resp, ev := h.do(&http.Client{Transport: tr}, req)
	tr.CloseIdleConnections()
	if resp.StatusCode != http.StatusMisdirectedRequest || ev.Decision.Reason != ReasonClassicalTLS || ev.Ban != "" || h.lastHdr != nil {
		t.Errorf("coalesced: %d %q ban %q", resp.StatusCode, ev.Decision.Reason, ev.Ban)
	}
	// A shared link of the host is no way round it; of another host it is
	// answered as before.
	shares, err := state.NewShares("")
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Shares = shares
	for host, want := range map[string]int{"secure.example.com": http.StatusMisdirectedRequest, "other.example.com": http.StatusNotFound} {
		req, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+SharePath+"nosuchtoken", nil)
		req.Host = host
		req.Header.Set("User-Agent", browserUA)
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("shared link on %s: %d", host, resp.StatusCode)
		}
	}
	tr.CloseIdleConnections()
	h.srv.Shares = nil
	if n := h.srv.pq.refused.Load(); n != 4 { // two handshakes, two requests on a coalesced connection
		t.Errorf("refused %d", n)
	}
	var metrics strings.Builder
	h.srv.WriteMetrics(&metrics)
	if !strings.Contains(metrics.String(), "tempeh_tls_post_quantum_refused_total 4") {
		t.Errorf("metrics:\n%s", metrics.String())
	}

	// A reload that fails on its certificates changes the list no more
	// than the rest: secure.example.com stays strict.
	broken := config.Default()
	broken.TLS.Cert, broken.TLS.Key = t.TempDir()+"/missing.crt", t.TempDir()+"/missing.key"
	if err := h.srv.ReloadCertificates(broken); err == nil {
		t.Fatal("a reload with missing certificates went through")
	}
	if err := get("secure.example.com", classical()); err == nil {
		t.Error("after a failed reload, a classical client let in")
	}

	// A reload: from now on every name.
	fresh := config.Default()
	fresh.TLS.RequirePostQuantum = []string{"*"}
	if err := h.srv.ReloadCertificates(fresh); err != nil {
		t.Fatal(err)
	}
	if err := get("other.example.com", classical()); err == nil {
		t.Error("after the reload, a classical client let in")
	}
	if err := get("other.example.com", &tls.Config{}); err != nil {
		t.Errorf("after the reload, a post-quantum client refused: %v", err)
	}
}

// An upstream with post_quantum: require is reached over a post-quantum
// key exchange or not at all, whichever check its certificate gets; a
// plain one (a route kept from before) is not used.
func TestUpstreamRequirePostQuantum(t *testing.T) {
	if _, err := poolServer().newUpstream(config.Upstreams{{URL: "http://10.0.0.5", Weight: 1}}, config.Health{}, "", false, config.TLSVerifyFull, true, false, config.Timeouts{}); err == nil {
		t.Error("a plain upstream under require")
	}
	serve := func(curves []tls.CurveID) (*httptest.Server, *x509.CertPool, *url.URL) {
		up := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		up.Config.ErrorLog = nil
		up.TLS = &tls.Config{CurvePreferences: curves}
		up.StartTLS()
		t.Cleanup(up.Close)
		roots := x509.NewCertPool()
		roots.AddCert(up.Certificate())
		u, _ := url.Parse(up.URL)
		return up, roots, u
	}
	for _, verify := range []string{config.TLSVerifyFull, config.TLSVerifyIgnoreExpiry, config.TLSVerifyOff} {
		for _, c := range []struct {
			curves []tls.CurveID
			pq     bool
			ok     bool
		}{
			{nil, true, true},
			{[]tls.CurveID{tls.X25519}, true, false},
			{[]tls.CurveID{tls.X25519}, false, true},
		} {
			up, roots, u := serve(c.curves)
			tr := upstreamTransport(u, false, verify, c.pq, roots, nil, 0)
			resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(up.URL)
			if err == nil {
				resp.Body.Close()
			}
			if (err == nil) != c.ok {
				t.Errorf("%s, curves %v, require %v: %v", verify, c.curves, c.pq, err)
			}
			// Refused in the handshake: a TLS failure, as the stats name it.
			if err != nil && upstreamFailure(err) != "tls" {
				t.Errorf("%s: failure %q for %v", verify, upstreamFailure(err), err)
			}
		}
	}
}
