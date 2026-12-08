package tlslink

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// get asks srv once through a client whose TLS config r watches.
func get(t *testing.T, r *Registry, kind, target string, srv *httptest.Server, c *tls.Config) error {
	t.Helper()
	base := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	if c != nil {
		base.MaxVersion, base.CurvePreferences, base.VerifyConnection, base.ServerName = c.MaxVersion, c.CurvePreferences, c.VerifyConnection, c.ServerName
	}
	tr := &http.Transport{TLSClientConfig: r.Config(kind, target, base)}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(srv.URL)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func one(t *testing.T, r *Registry) Link {
	t.Helper()
	l := r.List()
	if len(l) != 1 {
		t.Fatalf("links %+v", l)
	}
	return l[0]
}

// A handshake is noted with its version and key exchange: post-quantum
// as Go agrees by default, classical where one side cannot.
func TestObserve(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()

	r := New()
	if err := get(t, r, Upstream, "10.0.0.1:443", srv, nil); err != nil {
		t.Fatal(err)
	}
	if l := one(t, r); l.Kind != Upstream || l.Target != "10.0.0.1:443" || l.Version != "1.3" || l.Group != "X25519MLKEM768" || !l.PQ || l.Handshakes != 1 || l.At.IsZero() {
		t.Errorf("post-quantum %+v", l)
	}

	r = New()
	if err := get(t, r, Redis, "", srv, &tls.Config{ServerName: "example.com", CurvePreferences: []tls.CurveID{tls.X25519}}); err != nil {
		t.Fatal(err)
	}
	// No target: the server name.
	if l := one(t, r); l.Target != "example.com" || l.Group != "x25519" || l.PQ {
		t.Errorf("classical %+v", l)
	}

	r = New()
	if err := get(t, r, Logs, "logs:6514", srv, &tls.Config{MaxVersion: tls.VersionTLS12}); err != nil {
		t.Fatal(err)
	}
	if l := one(t, r); l.Version != "1.2" || l.PQ {
		t.Errorf("TLS 1.2 %+v", l)
	}

	// A handshake the config's own check refuses is not noted.
	r = New()
	refuse := &tls.Config{VerifyConnection: func(tls.ConnectionState) error { return errors.New("no") }}
	if err := get(t, r, OIDC, "", srv, refuse); err == nil {
		t.Fatal("refused handshake went through")
	}
	if l := r.List(); len(l) != 0 {
		t.Errorf("noted %+v", l)
	}
}

// The registry keeps as many links as it may, dropping the one seen
// longest ago, and cuts a long target.
func TestBounds(t *testing.T) {
	r := New()
	at := time.Unix(1_700_000_000, 0)
	r.now = func() time.Time { return at }
	cs := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}
	for i := range maxLinks + 10 {
		at = at.Add(time.Second)
		r.Observe(Lookup, "h"+strconv.Itoa(i), cs)
	}
	l := r.List()
	if len(l) != maxLinks {
		t.Fatalf("kept %d", len(l))
	}
	for _, x := range l {
		if n, _ := strconv.Atoi(strings.TrimPrefix(x.Target, "h")); n < 10 {
			t.Errorf("kept the oldest %s", x.Target)
		}
	}
	r.Observe(Lookup, strings.Repeat("a", 1000), cs)
	r.Observe(Lookup, strings.Repeat("a", 1000), cs)
	r.Observe(Lookup, "x"+strings.Repeat("ü", 200), cs) // cut where a character would be split
	for _, x := range r.List() {
		if !utf8.ValidString(x.Target) {
			t.Errorf("target %q", x.Target)
		}
	}
	for _, x := range r.List() {
		if len(x.Target) > maxTarget {
			t.Errorf("target of %d", len(x.Target))
		}
		if strings.HasPrefix(x.Target, "aaa") && x.Handshakes != 2 {
			t.Errorf("a cut target counted apart: %+v", x)
		}
	}
}
