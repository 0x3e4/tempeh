// Package tlslink keeps what tempeh's own TLS connections agreed: for each
// kind of link (the upstream, Redis, the log system) and its target, the
// TLS version and key exchange of the latest handshake, and whether that
// was post-quantum.
//
// A link is seen through its tls.Config: Config chains a VerifyConnection
// that notes the handshake, after the certificate checks passed. That runs
// for every handshake, a resumed one and one without certificate checks
// too. In TLS 1.2 it runs before the key exchange, so a TLS 1.2 link has
// no group: it is classical either way, ML-KEM being TLS 1.3 only.
package tlslink

import (
	"cmp"
	"crypto/tls"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/fingerprint"
)

// The kinds of link, as the status page names them.
const (
	Upstream = "upstream"  // requests to the upstream addresses
	Redis    = "redis"     // the state the workers share
	OIDC     = "oidc"      // the dashboard's and MCP's sign-in
	Logs     = "logs"      // logging.outputs
	History  = "history"   // events.history: older decisions read back
	Lookup   = "lookup"    // client addresses asked of a service
	Report   = "report"    // attacks reported to AbuseIPDB
	Alert    = "alert"     // alerts to Apprise
	EdgePush = "edge_push" // the bans handed on to a CDN (edge_push)
)

// maxLinks bounds the links kept: tempeh.yaml names a few; a target
// taken from the server name could be many.
const maxLinks = 64

// maxTarget bounds a target's length: a host name and port.
const maxTarget = 260

// PostQuantumGroups are the key exchanges a connection that must be
// post-quantum may agree: the hybrids of ML-KEM with a classical curve,
// as browsers and TLS libraries offer them, best known first.
var PostQuantumGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// RequirePostQuantum makes c (changed in place) refuse a classical
// handshake: TLS 1.3, and only the post-quantum groups.
func RequirePostQuantum(c *tls.Config) *tls.Config {
	c.MinVersion = tls.VersionTLS13
	c.CurvePreferences = slices.Clone(PostQuantumGroups)
	return c
}

// Link is a link's latest handshake.
type Link struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	// Version is the TLS version, "1.3" or "1.2".
	Version string `json:"version"`
	// Group is the key exchange agreed (X25519MLKEM768, x25519); empty
	// for TLS 1.2, whose group the handshake has not agreed yet when it
	// is noted.
	Group string `json:"group,omitempty"`
	// PQ: the key exchange was post-quantum.
	PQ bool      `json:"pq"`
	At time.Time `json:"at"`
	// Handshakes counts the handshakes seen since the start.
	Handshakes uint64 `json:"handshakes"`
}

// Registry holds the links of one worker.
type Registry struct {
	mu  sync.Mutex
	m   map[string]*Link
	now func() time.Time
}

// New is an empty registry.
func New() *Registry { return &Registry{m: map[string]*Link{}, now: time.Now} }

// Default is the registry tempeh's own clients note their links in.
var Default = New()

// Observe notes a handshake of a link. A new link takes the place of the
// one seen longest ago once the registry is full.
func (r *Registry) Observe(kind, target string, cs tls.ConnectionState) {
	if len(target) > maxTarget {
		target = strings.ToValidUTF8(target[:maxTarget], "") // not in the middle of a character
	}
	group, pq := "", false
	if cs.CurveID != 0 {
		group, pq = fingerprint.GroupName(uint16(cs.CurveID)), fingerprint.PostQuantum(uint16(cs.CurveID))
	}
	key := kind + "\x00" + target
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.m[key]
	if l == nil {
		if len(r.m) >= maxLinks {
			var oldest string
			for k, v := range r.m {
				if oldest == "" || v.At.Before(r.m[oldest].At) {
					oldest = k
				}
			}
			delete(r.m, oldest)
		}
		l = &Link{Kind: kind, Target: target}
		r.m[key] = l
	}
	l.Version, l.Group, l.PQ, l.At = versionName(cs.Version), group, pq, r.now()
	l.Handshakes++
}

// List is every link, by kind and target.
func (r *Registry) List() []Link {
	r.mu.Lock()
	out := make([]Link, 0, len(r.m))
	for _, l := range r.m {
		out = append(out, *l)
	}
	r.mu.Unlock()
	slices.SortFunc(out, func(a, b Link) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Target, b.Target))
	})
	return out
}

// Config is c (a copy; a new TLS 1.2+ config if nil) that notes each
// handshake as a link of kind to target, or to the server name with no
// target. A VerifyConnection of c runs first; a handshake it refuses is
// not noted.
func (r *Registry) Config(kind, target string, c *tls.Config) *tls.Config {
	if c == nil {
		c = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		c = c.Clone()
	}
	verify := c.VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if verify != nil {
			if err := verify(cs); err != nil {
				return err
			}
		}
		r.Observe(kind, cmp.Or(target, cs.ServerName), cs)
		return nil
	}
	return c
}

// Config notes the links of c in Default.
func Config(kind, target string, c *tls.Config) *tls.Config {
	return Default.Config(kind, target, c)
}

// Transport is rt (a copy of http.DefaultTransport if nil) noting its
// links as kind in Default, each to its server name. A RoundTripper that
// is no *http.Transport is returned as it is.
func Transport(kind string, rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		rt = http.DefaultTransport
	}
	t, ok := rt.(*http.Transport)
	if !ok {
		return rt
	}
	t = t.Clone()
	t.TLSClientConfig = Config(kind, "", t.TLSClientConfig)
	return t
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS10:
		return "1.0"
	}
	return ""
}
