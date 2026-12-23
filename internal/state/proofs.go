package state

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// ProofSeen is what tempeh keeps of a named proxy's proof (proxy_proof)
// once a worker has seen it: under which header, and when. With it the
// proof is required from the start, after a restart and on a new worker
// too: the grace for a proxy not set up yet would otherwise come back with
// every restart, and with it the word of the proxy's other customers.
type ProofSeen struct {
	Proxy  string    `json:"proxy"`
	Header string    `json:"header"` // lower case
	At     time.Time `json:"at"`     // when it was first seen, as kept
	// Required is since when a request without the proof is refused the
	// proxy's word on every worker; zero: on one it may be taken.
	Required time.Time `json:"required,omitzero"`
}

// maxProofsSeen bounds the table: there are only so many named proxies.
const maxProofsSeen = 16

// ProofsSeen keeps the named proxies whose proof a worker has seen: in a
// file next to the bans that all workers on a host share, or in Redis
// with cluster.redis, so one worker seeing it holds for all.
type ProofsSeen struct {
	r *Records[ProofSeen]
}

// NewProofsSeen loads the table from file if it exists ("" keeps it in
// memory).
func NewProofsSeen(file string) (*ProofsSeen, error) {
	r, err := newRecords(file, maxProofsSeen, func(name string, p ProofSeen) bool {
		return p.Proxy == name && proxyName(name) && headerName(p.Header) && !p.At.IsZero()
	}, nil)
	if err != nil {
		return nil, err
	}
	// Read before every change: a forget on a worker that had not read the
	// store since another kept the proof finds it, and says so.
	r.fresh = true
	return &ProofsSeen{r: r}, nil
}

// proxyName is the shape of a named proxy's name (cloudflare, fastly).
func proxyName(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// headerName is a lower-case HTTP header name (a token), as proxy_proof's
// are kept.
func headerName(s string) bool {
	return s != "" && len(s) <= 128 && !strings.ContainsFunc(s, func(c rune) bool {
		return c <= ' ' || c >= 0x7f || c >= 'A' && c <= 'Z' || strings.ContainsRune("()<>@,;:\\\"/[]?={}", c)
	})
}

// Watch calls fn with the table after every change, here or from another
// worker, before Snapshot has it. fn must not change the table. Call it
// before the table is used.
func (p *ProofsSeen) Watch(fn func(map[string]ProofSeen)) {
	p.r.mu.Lock()
	p.r.hook = fn
	p.r.mu.Unlock()
}

// Seen is the proof of the named proxy name kept under header, and whether
// there is one: kept under another header, it is not (proxy_proof's header
// was changed, the proxy sets the new one only once seen).
func (p *ProofsSeen) Seen(name, header string) (ProofSeen, bool) {
	if p == nil {
		return ProofSeen{}, false
	}
	e, ok := p.r.Snapshot()[name]
	return e, ok && e.Header == strings.ToLower(header)
}

// Kept reports whether a proof of name is kept, under any header.
func (p *ProofsSeen) Kept(name string) bool {
	if p == nil {
		return false
	}
	_, ok := p.r.Snapshot()[name]
	return ok
}

// Note keeps that a worker saw the proof of name under header, at.
func (p *ProofsSeen) Note(name, header string, at time.Time) error {
	return p.Keep(ProofSeen{Proxy: name, Header: header, At: at})
}

// Keep keeps e in place of what is kept of its proxy's proof.
func (p *ProofsSeen) Keep(e ProofSeen) error {
	e.Header, e.At, e.Required = strings.ToLower(e.Header), e.At.UTC(), e.Required.UTC()
	if !p.r.valid(e.Proxy, e) {
		return fmt.Errorf("proof of %q under %q: not a named proxy and header name to keep", e.Proxy, e.Header)
	}
	return p.r.Put(map[string]ProofSeen{e.Proxy: e}, false)
}

// Forget drops what was kept of name's proof, as the file or the store has
// it now: every worker takes its word without the proof again until one
// sees it. It reports whether there was any.
func (p *ProofsSeen) Forget(name string) (bool, error) { return p.r.Remove(name) }

// List returns the table, sorted by proxy.
func (p *ProofsSeen) List() []ProofSeen {
	out := make([]ProofSeen, 0)
	if p == nil {
		return out
	}
	for _, e := range p.r.Snapshot() {
		out = append(out, e)
	}
	slices.SortFunc(out, func(x, y ProofSeen) int { return strings.Compare(x.Proxy, y.Proxy) })
	return out
}

// Refresh picks up what other workers changed.
func (p *ProofsSeen) Refresh() error { return p.r.Refresh() }

// Share moves the table to st, for workers on different hosts.
func (p *ProofsSeen) Share(st Store) error { return p.r.Share(st) }

// Pend refuses changes until Share; see Records.Pend.
func (p *ProofsSeen) Pend() { p.r.Pend() }
