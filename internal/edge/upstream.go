package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/0x3e4/tempeh/internal/stats"
)

// upstreamTransport is how requests reach the upstream. With sniFromHost
// (an https upstream that keeps a certificate per site, such as nginx with
// listen 443 ssl behind tempeh), every connection goes to the upstream's
// address but asks for the request's host name in the TLS handshake, and
// the certificate is checked against that name. Connections are pooled per
// site. roots is nil outside tests: the system's.
func upstreamTransport(target *url.URL, sniFromHost bool, roots *x509.CertPool) http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns = 512
	t.MaxIdleConnsPerHost = 256
	t.ResponseHeaderTimeout = 60 * time.Second
	if !sniFromHost {
		return t
	}
	port := target.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(target.Hostname(), port)
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	t.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}
	t.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	// HTTP/1.1, as to a plain upstream.
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	return siteNames{next: t, port: port}
}

// siteNames sends each request to the site it names: the URL carries the
// Host, so the transport asks for it in the handshake and pools by it.
type siteNames struct {
	next http.RoundTripper
	port string
}

var errNoSiteName = errors.New("upstream_sni_from_host: the request names no site")

func (s siteNames) RoundTrip(r *http.Request) (*http.Response, error) {
	name := stats.Host(r.Host)
	if name == "" {
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, errNoSiteName
	}
	u := *r.URL
	u.Host = net.JoinHostPort(name, s.port)
	out := r.WithContext(r.Context())
	out.URL = &u
	return s.next.RoundTrip(out)
}
