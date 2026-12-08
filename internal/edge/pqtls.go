package edge

import (
	"crypto/tls"
	"net/http"
	"slices"
	"sync/atomic"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// pqHosts are tls.require_post_quantum: the hosts whose clients must
// agree a post-quantum key exchange. The handshake decides it, before any
// request, so a classical client's request is never sent at all: it gets
// a TLS alert (handshake_failure, or protocol_version below TLS 1.3).
type pqHosts struct {
	list    atomic.Pointer[[]string] // normalized, as config.HostPattern makes them, or "*"
	refused atomic.Uint64            // handshakes refused for want of a post-quantum group
}

func (p *pqHosts) set(list []string) {
	l := slices.Clone(list)
	p.list.Store(&l)
}

// required says whether a client that asked for the name sni must agree
// a post-quantum key exchange. A connection without a name only with "*".
func (p *pqHosts) required(sni string) bool {
	l := p.list.Load()
	if l == nil || len(*l) == 0 {
		return false
	}
	if slices.Contains(*l, "*") {
		return true
	}
	return config.HostMatches(*l, engine.NormalizeHost(sni))
}

// forClient is a GetConfigForClient: strict (TLS 1.3, the post-quantum
// groups only) for a name that requires it, else the config as it is.
// A hello that cannot meet it is counted, and fails in the handshake.
func (p *pqHosts) forClient(strict *tls.Config, hi *tls.ClientHelloInfo) *tls.Config {
	if !p.required(hi.ServerName) {
		return nil
	}
	if !offersPostQuantum(hi) {
		p.refused.Add(1)
	}
	return strict
}

// offersPostQuantum says the hello can agree a post-quantum key exchange
// tempeh takes: TLS 1.3 and one of the groups.
func offersPostQuantum(hi *tls.ClientHelloInfo) bool {
	if !slices.Contains(hi.SupportedVersions, tls.VersionTLS13) {
		return false
	}
	return slices.ContainsFunc(hi.SupportedCurves, func(c tls.CurveID) bool {
		return slices.Contains(tlslink.PostQuantumGroups, c)
	})
}

// classicalTLS says r came over TLS tempeh ended whose key exchange was
// not post-quantum.
func classicalTLS(r *http.Request) bool {
	return r.TLS != nil && !slices.Contains(tlslink.PostQuantumGroups, r.TLS.CurveID)
}

// strictConfig is c for the hosts that require post-quantum: a copy that
// keeps the certificates and protocols, without c's own GetConfigForClient.
func strictConfig(c *tls.Config) *tls.Config {
	s := c.Clone()
	s.GetConfigForClient = nil
	return tlslink.RequirePostQuantum(s)
}
