package edge

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"net/netip"
	"net/textproto"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// What a request's proof (proxy_proof) said.
const (
	ProofOK      = "ok"      // the secret, as the proxy sets it
	ProofMissing = "missing" // no proof header
	ProofWrong   = "wrong"   // a proof header, but not the secret (or twice)
)

// proofStat counts what one named proxy's requests proved, on this worker.
type proofStat struct {
	ok, missing, wrong atomic.Uint64
	lastOK             atomic.Int64 // Unix seconds
	// armed: this worker has seen the proof once since it started, so the
	// proxy is set up, and require holds. Before, a proxy not set up yet
	// would make every visitor its address. What a worker saw is kept
	// (proofsSeen), and holds for every worker from then on: see armed().
	armed atomic.Bool
	// present: the kept proofs held this proxy's, under any header, when
	// this worker last read them; noted: when it last tried to keep it
	// (Unix seconds), at most once a minute.
	present atomic.Bool
	noted   atomic.Int64
	// since is from when on this worker knows that no request was taken
	// without the proof, if it is required (Unix nanoseconds): it saw it
	// then. 0: it did not, or a worker took one since.
	since atomic.Int64
}

// armed reports whether require holds for the named proxy name: this
// worker has seen its proof, or one has and it was kept, under the header
// proxy_proof names now.
func (s *Server) armed(name string) bool {
	st := s.proofs[name]
	if st == nil {
		return false
	}
	if st.armed.Load() {
		return true
	}
	p, _ := s.cfg.Proof(name)
	_, ok := s.proofsSeen.Seen(name, p.Header)
	return ok
}

// ClientsProven says since when nobody else names a client through a CDN of
// trusted_proxies: on every worker a request without the proof is refused the
// CDN's word since then. unproven are the CDNs, by name, that every customer
// of theirs can still name any client through: no proof is required, or none
// was seen since it is. With no CDN there it is the zero time, as your own
// proxies are all that is trusted.
func (s *Server) ClientsProven() (since time.Time, unproven []string) {
	unproven = s.cfg.UnprovenProxies()
	for _, name := range s.cfg.RefreshedProxies() { // named, and the proof is required
		at, ok := s.provenSince(name)
		if !ok {
			unproven = append(unproven, name)
		} else if at.After(since) {
			since = at
		}
	}
	if len(unproven) > 0 {
		slices.Sort(unproven)
		return time.Time{}, unproven
	}
	return since, nil
}

// provenSince is ClientsProven for the named proxy name, whose proof is
// required: as the workers keep it, or, where it is not kept (yet, or by a
// host with a header of its own), as this one knows.
func (s *Server) provenSince(name string) (time.Time, bool) {
	st := s.proofs[name]
	if st == nil {
		return time.Time{}, false
	}
	p, _ := s.cfg.Proof(name)
	if seen, ok := s.proofsSeen.Seen(name, p.Header); ok {
		return seen.Required, !seen.Required.IsZero()
	}
	if own := st.since.Load(); own != 0 {
		return time.Unix(0, own), true
	}
	return time.Time{}, false
}

// takenWithout keeps that this worker takes the word of e's proxy without the
// proof, so that no worker counts it as required since then. At the start, and
// when one that requires it says so: while they are restarted one by one.
func (s *Server) takenWithout(e state.ProofSeen) {
	if p, _ := s.cfg.Proof(e.Proxy); p.Require || e.Required.IsZero() {
		return
	}
	e.Required = time.Time{}
	go func() {
		if err := s.proofsSeen.Keep(e); err != nil && !errors.Is(err, state.ErrNotShared) {
			s.log.Warn("proxy_proof is not required here, but that is not kept", "proxy", e.Proxy, "err", err)
		}
	}()
}

// KeepProofs keeps the proofs the workers have seen in ps (a file next to
// the bans, or Redis): one seen holds after a restart and on every
// worker. Call it before serving.
func (s *Server) KeepProofs(ps *state.ProofsSeen) {
	s.proofsSeen = ps
	for name, st := range s.proofs {
		st.present.Store(ps.Kept(name))
	}
	ps.Watch(s.proofsChanged)
	for _, e := range ps.List() {
		s.takenWithout(e)
	}
}

// proofsChanged follows the kept proofs: one gone (tempeh ctl proof
// forget) holds no more on any worker, what it saw itself included, until
// one sees it again. Kept under another header (a host of the cluster
// with a header of its own, or one changed over) it is not gone: this
// worker keeps what it saw, and keeps it under its own header again.
func (s *Server) proofsChanged(m map[string]state.ProofSeen) {
	for _, e := range m {
		s.takenWithout(e)
	}
	for name, st := range s.proofs {
		e, ok := m[name]
		if p, _ := s.cfg.Proof(name); ok && e.Header == p.Header && e.Required.IsZero() {
			st.since.Store(0) // a worker takes requests without it
		}
		if !st.present.Swap(ok) || ok {
			continue
		}
		st.armed.Store(false)
		st.since.Store(0)
		st.noted.Store(0)
		s.log.Warn("proxy_proof forgotten: its proxy's word is taken without it until a worker sees it again", "proxy", name)
	}
}

// ProofsSeen is the table of the proofs seen, kept.
func (s *Server) ProofsSeen() *state.ProofsSeen { return s.proofsSeen }

// keep keeps that this worker saw name's proof, and since when it is
// required, unless that is kept already: at most once a minute, off the
// request's way.
func (s *Server) keep(name string) {
	st := s.proofs[name]
	p, _ := s.cfg.Proof(name)
	now := time.Now()
	seen, ok := s.proofsSeen.Seen(name, p.Header)
	if ok && (!p.Require || !seen.Required.IsZero() && !seen.Required.After(now)) { // after now: a clock was ahead
		return
	}
	last := st.noted.Load()
	if now.Unix()-last < 60 || !st.noted.CompareAndSwap(last, now.Unix()) {
		return
	}
	e := state.ProofSeen{Proxy: name, Header: p.Header, At: now}
	if ok && seen.At.Before(now) {
		e.At = seen.At
	}
	if p.Require {
		e.Required = now
		if own := st.since.Load(); own != 0 {
			e.Required = time.Unix(0, own)
		}
	}
	go func() {
		if err := s.proofsSeen.Keep(e); err != nil {
			s.log.Warn("proxy_proof seen, but not kept: a restart takes its proxy's word without it again until it is seen", "proxy", name, "err", err)
		}
	}()
}

// ProofStatus is what a named proxy's requests proved on this worker.
// Header is "" for a named proxy without proxy_proof: its ranges alone
// are trusted.
type ProofStatus struct {
	Proxy   string    `json:"proxy"`
	Header  string    `json:"header"`
	Require bool      `json:"require"`
	Armed   bool      `json:"armed"`
	OK      uint64    `json:"ok"`
	Missing uint64    `json:"missing"`
	Wrong   uint64    `json:"wrong"`
	LastOK  time.Time `json:"last_ok,omitzero"`
	// SeenSince: a worker saw the proof then, and it was kept, so it is
	// required from the start, after a restart and on every worker.
	SeenSince time.Time `json:"seen_since,omitzero"`
}

// ProofStatus lists proxy_proof's proxies, by name.
func (s *Server) ProofStatus() []ProofStatus {
	var out []ProofStatus
	for _, name := range s.cfg.NamedProxies() {
		if _, ok := s.proofs[name]; !ok {
			out = append(out, ProofStatus{Proxy: name}) // no proof: its ranges alone are trusted
		}
	}
	for name, st := range s.proofs {
		p, _ := s.cfg.Proof(name)
		ps := ProofStatus{Proxy: name, Header: p.Header, Require: p.Require, Armed: s.armed(name),
			OK: st.ok.Load(), Missing: st.missing.Load(), Wrong: st.wrong.Load()}
		if seen, ok := s.proofsSeen.Seen(name, p.Header); ok {
			ps.SeenSince = seen.At
		}
		if t := st.lastOK.Load(); t > 0 {
			ps.LastOK = time.Unix(t, 0).UTC()
		}
		out = append(out, ps)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Proxy < out[j].Proxy })
	return out
}

// via is the way a request came: who sent it, through which proxies, and
// what the named one among them proved.
type via struct {
	client      netip.Addr
	trustedPeer bool   // the peer may say who it forwards for
	ownPeer     bool   // the peer is an address of trusted_proxies, not a named proxy's
	proxy       string // req.Proxy: "cloudflare", "trusted" or ""
	named       string // the named proxy (cloudflare) it came through, if any
	proof       string // what its proof said; "" with no proxy_proof for it
	// unproven: the proof was required and not there, so the named
	// proxy's word was not taken: the client is the address it came
	// from, and it did not come through your account with the proxy.
	unproven bool
}

// proxyOf is the name of the trusted proxy an address belongs to, as
// config.Proxy has it, or else a named proxy whose list this worker
// fetched holds it (proxy_lists). An address of your own stays yours: a
// list from elsewhere never names it.
func (s *Server) proxyOf(a netip.Addr) string {
	if name := s.cfg.Proxy(a); name != "" {
		return name
	}
	return s.CDN.Name(a)
}

// trustedAddr reports whether a is a trusted proxy's address.
func (s *Server) trustedAddr(a netip.Addr) bool { return s.proxyOf(a) != "" }

// unlistedBunny asks for Bunny's list early when a request from a, an
// address no list knows, carries Bunny's proof: Bunny's servers are single
// addresses that change as it adds them. The address does not count as
// Bunny's until its list holds it: the secret alone would let whoever
// holds it name any client from a server of their own. It reports whether
// it asked.
func (s *Server) unlistedBunny(r *http.Request, a netip.Addr) bool {
	if _, ok := s.cfg.Proof("bunny"); !ok || !a.IsGlobalUnicast() || a.IsPrivate() || s.proofOf(r, "bunny") != ProofOK {
		return false
	}
	return s.CDN.Soon("bunny")
}

// proxyOwnHeaders are the headers each named proxy sets itself, by prefix
// (canonical form).
var proxyOwnHeaders = []struct{ prefix, proxy string }{
	{"Cf-", "cloudflare"},
	{"Cloudfront-", "cloudfront"}, {"X-Amz-Cf-", "cloudfront"},
	{"Fastly-", "fastly"},
	{"Cdn-", "bunny"},
}

// otherProxys reports whether the header k is one a named proxy other
// than named sets. Through named, it is the sender's own word, passed on:
// Fastly does not take out a CF-IPCountry or CF-Connecting-IP a client
// wrote. Without a named proxy (your own, a tunnel) nothing changes.
func otherProxys(k, named string) bool {
	if named == "" {
		return false
	}
	k = textproto.CanonicalMIMEHeaderKey(strings.ReplaceAll(k, "_", "-"))
	if k == "Cdn-Loop" {
		return false // every CDN's (RFC 8586), Bunny's prefix notwithstanding
	}
	for _, o := range proxyOwnHeaders {
		if strings.HasPrefix(k, o.prefix) {
			return o.proxy != named
		}
	}
	return false
}

// proxySets are the headers of clientSaid each named proxy sets itself,
// over what a client wrote. The rest of clientSaid (True-Client-IP,
// X-Original-URL, Fastly-Client-IP, which Fastly keeps as a client sent
// it) a CDN passes on as the client wrote it.
var proxySets = map[string][]string{
	"cloudflare": {"Cf-Connecting-Ip", "Cf-Connecting-Ipv6", "Cf-Ipcountry"},
	"cloudfront": {"Cloudfront-Viewer-Address", "Cloudfront-Viewer-Country"},
}

// saidByProxy reports whether the header k, through the named proxy
// named, is the proxy's word: one it sets itself, or its client_header.
func (s *Server) saidByProxy(k, named string) bool {
	k = textproto.CanonicalMIMEHeaderKey(k)
	if p, ok := s.cfg.Proof(named); ok && p.ClientHeader != "" && strings.EqualFold(k, p.ClientHeader) {
		return true
	}
	return slices.Contains(proxySets[named], k)
}

// otherClientHeader reports whether the header k is the client_header of
// a named proxy the request did not come through, vouched: then it is
// what the sender wrote, and an app reading it would believe that.
func (s *Server) otherClientHeader(k string, vouched bool, named string) bool {
	dashed := strings.ReplaceAll(k, "_", "-")
	for n, p := range s.cfg.ProxyProof {
		// Spelled with "_", it is the sender's even through its own CDN:
		// the CDN overwrites the name it sets, and a CGI-style app reads
		// both as one.
		if p.ClientHeader != "" && strings.EqualFold(dashed, p.ClientHeader) && (dashed != k || !vouched || n != named) {
			return true
		}
	}
	return false
}

// proofOf checks the proof a request carries for the named proxy name;
// "" when proxy_proof has none for it.
func (s *Server) proofOf(r *http.Request, name string) string {
	p, ok := s.cfg.Proof(name)
	if !ok {
		return ""
	}
	vs := r.Header.Values(p.Header)
	if len(vs) == 0 {
		return ProofMissing
	}
	if len(vs) == 1 {
		for _, secret := range p.Secrets {
			if subtle.ConstantTimeCompare([]byte(vs[0]), []byte(secret)) == 1 {
				return ProofOK
			}
		}
	}
	return ProofWrong
}

// via reads the way a request came from its peer and X-Forwarded-For. A
// named proxy's address vouches for the hop before it only with its proof,
// where proxy_proof requires one: a wrong one never, none once this worker
// has seen it.
func (s *Server) via(r *http.Request, peer netip.Addr) via {
	v := via{client: peer}
	namedHop := false
	// hop is the named proxy's address where it names the visitor in a
	// header of its own (client_header), read in place of X-Forwarded-For.
	var hop netip.Addr
	clientHeader := ""
	trust := func(a netip.Addr) bool {
		name := s.proxyOf(a)
		fetched := name != "" && s.cfg.Proxy(a) == ""
		switch {
		case name == "":
			if !namedHop {
				s.unlistedBunny(r, a)
			}
			return false
		case name == "trusted":
			return true
		case namedHop:
			// A named proxy vouches for the hop before it, once: an address
			// of its ranges further on is a client of it (a Worker, WARP),
			// or one the sender wrote, never a proxy passing a request on.
			return false
		}
		namedHop = true
		proof := s.proofOf(r, name)
		accept := func() bool {
			if p, ok := s.cfg.Proof(name); ok && p.ClientHeader != "" {
				hop, clientHeader = a, p.ClientHeader
			}
			return true
		}
		if v.named == "" {
			v.named, v.proof = name, proof
		}
		if proof == ProofOK || proof == "" && !fetched {
			return accept()
		}
		if fetched {
			// Known from a list fetched at run time only: its word counts with
			// the proof alone, seen yet or not, as a list forged on its way
			// must name no client.
			v.unproven = true
			return false
		}
		// Required, a wrong proof is never taken: the grace before a worker
		// has seen the proof is for a CDN not set up yet, which sends none.
		// A wrong one is another secret (a host of the cluster with its own,
		// one changed over without the new one listed here) or a guess.
		if p, _ := s.cfg.Proof(name); p.Require && (proof == ProofWrong || s.armed(name)) {
			v.unproven = true
			return false
		}
		return accept() // not required (yet): taken, and warned about
	}
	v.trustedPeer = trust(peer)
	if !v.trustedPeer {
		return v
	}
	v.proxy = s.proxyOf(peer)
	v.ownPeer = v.proxy == "trusted"
	if ip := clientFromXFF(r.Header.Values("X-Forwarded-For"), trust); ip.IsValid() {
		v.client = ip
	}
	if clientHeader != "" {
		// The proxy names the visitor itself. Without that header, with two,
		// or with anything but an address, the client is the proxy's own.
		v.client = hop
		if vs := r.Header.Values(clientHeader); len(vs) == 1 {
			if a, err := netip.ParseAddr(strings.TrimSpace(vs[0])); err == nil && a.Zone() == "" {
				v.client = a.Unmap()
			}
		}
	}
	switch {
	case v.unproven:
		v.proxy = "" // not through your account with the named proxy
	case v.named != "":
		v.proxy = v.named
	}
	return v
}

// noteProof counts what a request to the edge proved, and arms require
// once the proof was there.
func (s *Server) noteProof(v via) {
	st := s.proofs[v.named]
	if st == nil || v.proof == "" {
		return
	}
	switch v.proof {
	case ProofOK:
		st.ok.Add(1)
		st.lastOK.Store(time.Now().Unix())
		s.arm(v)
	case ProofMissing:
		st.missing.Add(1)
	case ProofWrong:
		st.wrong.Add(1)
	}
}

// arm makes require hold, once the proof was there: the edge's requests
// and those to tempeh's own listeners (Forwarded) arm it, so a dashboard
// or MCP listener behind the proxy is held to it as well.
func (s *Server) arm(v via) {
	st := s.proofs[v.named]
	if st == nil || v.proof != ProofOK {
		return
	}
	// Armed first: a proof forgotten meanwhile (proofsChanged) is kept
	// again below, as this request proved it.
	if now, was := time.Now().UnixNano(), st.since.Load(); was == 0 || was > now { // later than now: the clock was ahead
		st.since.CompareAndSwap(was, now)
	}
	was := st.armed.Swap(true)
	s.keep(v.named) // unless kept under its header: a lookup, then at most a note a minute
	if was {
		return
	}
	if p, _ := s.cfg.Proof(v.named); p.Require {
		s.log.Info("proxy_proof seen: its requests need the proof from now on", "proxy", v.named)
	}
}

// ClientHeaders are the headers Forwarded reads to name a request's
// client: X-Forwarded-For, the edge's mark on a route to this listener,
// and the proof and client_header of each proxy_proof. A request made in
// process from another carries them over, so Forwarded names the same
// client for both.
func (s *Server) ClientHeaders() []string {
	out := []string{"X-Forwarded-For", edgeClientHeader}
	for _, p := range s.cfg.ProxyProof {
		out = append(out, p.Header)
		if p.ClientHeader != "" {
			out = append(out, p.ClientHeader)
		}
	}
	return out
}

// dropProof takes the proof headers off a request: the upstream never
// gets the secret, nor do the decisions.
func (s *Server) dropProof(r *http.Request) {
	for _, p := range s.cfg.ProxyProof {
		r.Header.Del(p.Header)
	}
}
