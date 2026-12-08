package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/0x3e4/tempeh/internal/certs"
	"github.com/0x3e4/tempeh/internal/config"
)

// Run serves HTTP and/or HTTPS until ctx is cancelled, then shuts down
// gracefully.
func (s *Server) Run(ctx context.Context) error {
	g, ctx := errgroup.WithContext(ctx)
	newServer := s.httpServer
	var servers []*http.Server
	// listen opens a TCP listener, reading the PROXY protocol from
	// trusted load balancers if configured.
	listen := func(addr string) (net.Listener, error) {
		ln, err := listenTCP(addr)
		if err != nil || !s.cfg.Listen.ProxyProtocol {
			return ln, err
		}
		return proxyListener{Listener: ln, trusted: s.cfg.ProxyProtocolPeer}, nil
	}

	if addr := s.cfg.Listen.HTTP; addr != "" {
		srv := newServer()
		ln, err := listen(addr)
		if err != nil {
			return err
		}
		servers = append(servers, srv)
		s.log.Info("listening", "proto", "http", "addr", ln.Addr().String(), "proxy_protocol", s.cfg.Listen.ProxyProtocol)
		g.Go(func() error { return ignoreClosed(srv.Serve(captureListener{Listener: ln, plain: true})) })
	}
	if addr := s.cfg.Listen.Onion; addr != "" {
		srv := newServer()
		ln, err := listenTCP(addr)
		if err != nil {
			return fmt.Errorf("listen.onion: %w", err)
		}
		servers = append(servers, srv)
		s.log.Info("listening", "proto", "onion", "addr", ln.Addr().String())
		// plain: the SYN and the round trips are tor's; the head of the
		// request is the visitor's, passed on unchanged.
		ln = onionListener{Listener: ln, warn: s.onionRefused}
		g.Go(func() error { return ignoreClosed(srv.Serve(captureListener{Listener: ln, plain: true})) })
	}
	if addr := s.cfg.Listen.HTTPS; addr != "" {
		if s.Certs == nil {
			return errors.New("listen.https: no certificates loaded")
		}
		srv := newServer()
		ln, err := listen(addr)
		if err != nil {
			return err
		}
		servers = append(servers, srv)
		s.log.Info("listening", "proto", "https", "addr", ln.Addr().String(), "proxy_protocol", s.cfg.Listen.ProxyProtocol)
		g.Go(func() error { return ignoreClosed(srv.Serve(s.tlsListener(srv, captureListener{Listener: ln}))) })
		for _, c := range s.Certs.Certs() {
			s.log.Info("certificate", "name", c.Name, "path", c.Path, "not_after", c.NotAfter.Format(time.DateOnly))
		}
		if every := s.cfg.TLS.Reload; every > 0 {
			go s.Certs.Run(ctx, every)
		}
	}
	var h3 *http3Server
	if s.cfg.Listen.HTTP3 {
		var err error
		if h3, err = s.listenHTTP3(); err != nil {
			return fmt.Errorf("listen.http3: %w", err)
		}
		g.Go(h3.serve)
		s.altSvc.Store(altSvc(s.cfg.Listen.HTTP3Port))
		s.log.Info("listening", "proto", "http3", "addr", s.cfg.Listen.HTTPS+"/udp", "alt_svc_port", s.cfg.Listen.HTTP3Port,
			"retry_above", s.cfg.Listen.HTTP3Retry)
	}
	if s.cfg.Auth.Enabled {
		s.log.Info("answering auth requests", "auth", AuthPath, "page", PagePath, "trusted_proxies", s.cfg.TrustedProxies)
	}
	if len(servers) == 0 {
		return errors.New("no listener configured (listen.http / listen.https)")
	}

	g.Go(func() error {
		s.checkUpstreams(ctx) // the health checks, until shutdown
		return nil
	})
	g.Go(func() error {
		<-ctx.Done()
		// Drain first: a load balancer that still sends this worker a
		// connection gets an answer, and every connection closes after it,
		// so clients reconnect, to another worker once the listeners close.
		if d := s.cfg.Listen.Drain; d > 0 {
			s.draining.Store(true)
			s.altSvc.Store("") // no new HTTP/3 connections to a worker on its way out
			for _, srv := range servers {
				srv.SetKeepAlivesEnabled(false)
			}
			s.log.Info("draining", "for", d.String())
			time.Sleep(d)
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		for _, srv := range servers {
			_ = srv.Shutdown(shutdownCtx)
		}
		if h3 != nil {
			h3.shutdown(shutdownCtx)
		}
		return nil
	})
	return g.Wait()
}

// Draining reports whether the server is stopping: it still answers, but
// closes every connection after the answer.
func (s *Server) Draining() bool { return s.draining.Load() }

// httpServer returns a server for the edge listeners with timeouts that
// bound how long a client can hold a connection.
func (s *Server) httpServer() *http.Server {
	return &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second, // slowloris protection
		ReadTimeout:       s.cfg.Limits.ReadTimeout,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ConnContext:       connContext,
	}
}

// tlsListener sets up srv for HTTPS and returns the listener to Serve:
// what ServeTLS does, except that the connections are tempeh's tlsConns,
// whose first HTTP/2 frames it reads (h2.fingerprint). "h2" in NextProtos
// makes Serve configure HTTP/2, as ServeTLS would.
func (s *Server) tlsListener(srv *http.Server, ln net.Listener) net.Listener {
	srv.TLSConfig = &tls.Config{GetCertificate: s.Certs.GetCertificate, MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"}}
	strict := strictConfig(srv.TLSConfig)
	srv.TLSConfig.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		return s.pq.forClient(strict, hi), nil
	}
	return tlsListener{Listener: ln, config: srv.TLSConfig.Clone()}
}

func ignoreClosed(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// certificates loads the certificates for listen.https, or generates one
// with tls.self_signed when none is configured.
func (s *Server) certificates() (*certs.Store, error) {
	t := s.cfg.TLS
	if t.Cert != "" || len(t.Certificates) > 0 || t.Dir != "" {
		return certs.New(certs.Pair{Cert: t.Cert, Key: t.Key}, t.Certificates, t.Dir, s.log)
	}
	if !t.SelfSigned {
		return nil, errors.New("listen.https needs tls.cert and tls.key, tls.certificates or tls.dir (or tls.self_signed for testing)")
	}
	s.log.Warn("using a generated self-signed certificate; do not use in production")
	c, err := SelfSigned()
	if err != nil {
		return nil, err
	}
	return certs.Static(c, s.log), nil
}

// ReloadCertificates applies the certificate lists of a reloaded config
// and reads the files again. On an error, or with none configured, the
// certificates served so far stay, and so does tls.require_post_quantum,
// as the rest of the config: otherwise it applies to the handshakes from
// then on.
func (s *Server) ReloadCertificates(cfg *config.Config) error {
	t := cfg.TLS
	if s.Certs != nil && (t.Cert != "" || len(t.Certificates) > 0 || t.Dir != "") {
		if err := s.Certs.Configure(certs.Pair{Cert: t.Cert, Key: t.Key}, t.Certificates, t.Dir); err != nil {
			return err
		}
	}
	s.pq.set(t.RequirePostQuantum)
	return nil
}

// SelfSigned generates a throwaway certificate for localhost.
func SelfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "tempeh self-signed"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}
