package edge

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/0x3e4/tempeh/internal/fingerprint"
)

// h3conn is what tempeh knows about a QUIC connection: the ClientHello
// crypto/tls read during its handshake.
type h3conn struct {
	mu    sync.Mutex
	hello *fingerprint.ClientHello
}

func (c *h3conn) set(h *fingerprint.ClientHello) {
	c.mu.Lock()
	c.hello = h
	c.mu.Unlock()
}

func (c *h3conn) get() *fingerprint.ClientHello {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hello
}

type h3Key struct{}

func h3From(ctx context.Context) *h3conn {
	c, _ := ctx.Value(h3Key{}).(*h3conn)
	return c
}

// http3Server serves HTTP/3 on a UDP socket: quic-go's QUIC and HTTP/3,
// with tempeh's handler. Every worker can bind the same port
// (SO_REUSEPORT), so a rolling update keeps HTTP/3 up.
type http3Server struct {
	srv *http3.Server
	tr  *quic.Transport
	ln  *quic.EarlyListener

	// newConns counts the connections begun this second, against
	// listen.http3_retry.
	second   atomic.Int64
	newConns atomic.Int64
}

// listenHTTP3 opens the UDP side of listen.https.
func (s *Server) listenHTTP3() (*http3Server, error) {
	pc, err := listenUDP(s.cfg.Listen.HTTPS)
	if err != nil {
		return nil, err
	}
	h := &http3Server{}
	retry := int64(s.cfg.Listen.HTTP3Retry)
	h.tr = &quic.Transport{
		Conn: pc,
		// Every connection carries a holder for its ClientHello, which
		// crypto/tls sees in the handshake (ClientHelloInfo.Context).
		ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			return context.WithValue(ctx, h3Key{}, &h3conn{}), nil
		},
		// Under load, a client proves it owns its address (a Retry: one
		// round trip) before tempeh keeps any state for it, so spoofed
		// Initials cannot fill it up.
		VerifySourceAddress: func(net.Addr) bool {
			now := time.Now().Unix()
			if h.second.Swap(now) != now {
				h.newConns.Store(0)
			}
			return h.newConns.Add(1) > retry
		},
	}
	var strict *tls.Config // for the hosts that require post-quantum
	tlsConf := &tls.Config{
		GetCertificate: s.Certs.GetCertificate,
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{http3.NextProtoH3},
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			if c := h3From(hi.Context()); c != nil {
				c.set(fingerprint.FromInfo(hi, true))
			}
			return s.pq.forClient(strict, hi), nil
		},
	}
	strict = strictConfig(tlsConf)
	quicConf := &quic.Config{
		Allow0RTT:            false, // replayable: a POST could run twice
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       120 * time.Second,
		MaxIncomingStreams:   100,
	}
	if h.ln, err = h.tr.ListenEarly(tlsConf, quicConf); err != nil {
		_ = pc.Close()
		return nil, err
	}
	h.srv = &http3.Server{
		Handler:        s,
		QUICConfig:     quicConf,
		TLSConfig:      tlsConf,
		MaxHeaderBytes: 64 << 10,
		IdleTimeout:    120 * time.Second,
	}
	return h, nil
}

func (h *http3Server) serve() error { return ignoreClosed(h.srv.ServeListener(h.ln)) }

func (h *http3Server) shutdown(ctx context.Context) {
	_ = h.srv.Shutdown(ctx) // GOAWAY, then wait for the requests in flight
	_ = h.ln.Close()
	_ = h.tr.Close()
}

// altSvc is the Alt-Svc header HTTPS answers carry with listen.http3:
// where the same site is over HTTP/3, for a day.
func altSvc(port int) string {
	return fmt.Sprintf(`h3=":%s"; ma=86400`, strconv.Itoa(port))
}
