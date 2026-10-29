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
	"math/big"
	"net"
	"net/http"
	"time"

	"golang.org/x/sync/errgroup"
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
		ln, err := net.Listen("tcp", addr)
		if err != nil || !s.cfg.Listen.ProxyProtocol {
			return ln, err
		}
		return proxyListener{Listener: ln, trusted: s.cfg.Trusted}, nil
	}

	if addr := s.cfg.Listen.HTTP; addr != "" {
		srv := newServer()
		ln, err := listen(addr)
		if err != nil {
			return err
		}
		servers = append(servers, srv)
		s.log.Info("listening", "proto", "http", "addr", ln.Addr().String(), "proxy_protocol", s.cfg.Listen.ProxyProtocol)
		g.Go(func() error { return ignoreClosed(srv.Serve(ln)) })
	}
	if addr := s.cfg.Listen.HTTPS; addr != "" {
		cert, err := s.certificate()
		if err != nil {
			return err
		}
		srv := newServer()
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		ln, err := listen(addr)
		if err != nil {
			return err
		}
		servers = append(servers, srv)
		s.log.Info("listening", "proto", "https", "addr", ln.Addr().String(), "proxy_protocol", s.cfg.Listen.ProxyProtocol)
		// ServeTLS enables HTTP/2 and wraps our capturing listener in TLS.
		g.Go(func() error { return ignoreClosed(srv.ServeTLS(captureListener{ln}, "", "")) })
	}
	if s.cfg.Auth.Enabled {
		s.log.Info("answering auth requests", "auth", AuthPath, "page", PagePath, "trusted_proxies", s.cfg.TrustedProxies)
	}
	if len(servers) == 0 {
		return errors.New("no listener configured (listen.http / listen.https)")
	}

	g.Go(func() error {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		for _, srv := range servers {
			_ = srv.Shutdown(shutdownCtx)
		}
		return nil
	})
	return g.Wait()
}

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

func ignoreClosed(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) certificate() (tls.Certificate, error) {
	if s.cfg.TLS.Cert != "" {
		return tls.LoadX509KeyPair(s.cfg.TLS.Cert, s.cfg.TLS.Key)
	}
	if !s.cfg.TLS.SelfSigned {
		return tls.Certificate{}, errors.New("listen.https needs tls.cert and tls.key (or tls.self_signed for testing)")
	}
	s.log.Warn("using a generated self-signed certificate; do not use in production")
	return SelfSigned()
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
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
