package verify

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/engine"
)

// Web Bot Auth: bots and agents sign their requests with HTTP message
// signatures (RFC 9421) and name the origin of their keys in
// Signature-Agent. A valid signature proves who sent the request, whatever
// its address or User-Agent.

// DirectoryPath is where a signature agent publishes its keys.
const DirectoryPath = "/.well-known/http-message-signatures-directory"

// Signatures verifies Web Bot Auth signatures. Keys are only ever fetched
// from the configured agents: an agent named in a request is attacker input,
// and fetching whatever it names would let anyone make tempeh send requests
// (to internal addresses, too).
type Signatures struct {
	agents map[string]classify.Agent // by origin
	maxAge time.Duration             // longest created..expires accepted
	client *http.Client
	log    *slog.Logger
	now    func() time.Time

	mu     sync.Mutex
	keys   map[string]*keySet // by origin
	nonces map[string]time.Time

	// Serves, if set, reports whether a host is one this deployment
	// serves. A signature covers the host it was made for; one made for
	// another site proves nothing here, and nothing else stops a client
	// from naming that site in Host and in the TLS handshake. Without it
	// no signature verifies.
	Serves func(host string) bool

	// Claim, if set, records a nonce where every worker sees it
	// (cluster.redis), so a captured request is good once in the cluster,
	// not once per worker. It reports whether the nonce is new; on an
	// error the nonce is checked here only.
	Claim func(nonce string, until time.Time) (bool, error)
}

type keySet struct {
	keys    map[string]agentKey // by JWK thumbprint
	until   time.Time           // refetch after
	fetched time.Time           // when the directory last answered with its keys
	loading bool
	err     error
}

// agentKey is a key of an agent's directory with the window it is good in
// (0: no bound), checked whenever it is used.
type agentKey struct {
	key      ed25519.PublicKey
	nbf, exp int64
}

// maxStale is how long the keys of a directory that can't be reached stay
// good: an outage must not keep a withdrawn key trusted for ever.
const maxStale = 24 * time.Hour

var (
	errNoUsableKey   = errors.New("no usable Ed25519 key in the directory")
	errDirectoryGone = errors.New("the key directory is gone")
)

// NewSignatures verifies signatures of the given agents (by origin).
func NewSignatures(agents []classify.Agent, maxAge time.Duration, log *slog.Logger) *Signatures {
	s := &Signatures{agents: map[string]classify.Agent{}, maxAge: maxAge, log: log, now: time.Now,
		keys: map[string]*keySet{}, nonces: map[string]time.Time{}}
	for _, a := range agents {
		s.agents[a.Origin] = a
	}
	s.client = &http.Client{
		Timeout: 15 * time.Second,
		// The directory must answer itself (draft-ietf-webbotauth-httpsig-protocol).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return s
}

// Agents returns the configured agents' origins.
func (s *Signatures) Agents() []string {
	out := make([]string, 0, len(s.agents))
	for o := range s.agents {
		out = append(out, o)
	}
	return out
}

// Verify checks the request's Web Bot Auth signature. It never blocks on
// the network: without the agent's keys yet it starts fetching them and
// reports false for this request.
func (s *Signatures) Verify(r *engine.Request) (classify.Agent, bool) {
	if r.Headers["signature"] == "" || r.Headers["signature-input"] == "" || r.Headers["signature-agent"] == "" {
		return classify.Agent{}, false
	}
	// Checked on every request that carries them, before bans and limits:
	// real ones are a few hundred bytes.
	for _, h := range []string{"signature", "signature-input", "signature-agent"} {
		if len(r.Headers[h]) > maxSignatureHeader {
			return classify.Agent{}, false
		}
	}
	a, err := s.verify(r)
	if err != nil {
		return classify.Agent{}, false
	}
	return a, true
}

var errUnverified = errors.New("signature not verified")

// maxSignatureHeader and maxComponents bound the work a signature costs:
// each component is resolved against the headers.
const (
	maxSignatureHeader = 4 << 10
	maxComponents      = 16
)

func (s *Signatures) verify(r *engine.Request) (classify.Agent, error) {
	inputs, err := parseDictionary(r.Headers["signature-input"])
	if err != nil {
		return classify.Agent{}, err
	}
	sigs, err := parseDictionary(r.Headers["signature"])
	if err != nil {
		return classify.Agent{}, err
	}
	for _, in := range inputs {
		if tag, _ := in.param("tag"); !in.isList || tag != "web-bot-auth" {
			continue
		}
		var sig []byte
		for _, m := range sigs {
			if m.key == in.key && !m.isList {
				sig, _ = m.item.val.([]byte)
			}
		}
		if sig == nil {
			return classify.Agent{}, errUnverified
		}
		return s.check(r, in, sig)
	}
	return classify.Agent{}, errUnverified
}

func (s *Signatures) check(r *engine.Request, in sfMember, sig []byte) (classify.Agent, error) {
	if len(in.list) > maxComponents {
		return classify.Agent{}, errUnverified
	}
	// Which agent: the Signature-Agent member (or legacy value) the
	// signature covers. It must also cover the host it was made for, or it
	// would be good for any site (draft-ietf-webbotauth-httpsig-protocol).
	origin, host := "", false
	for _, c := range in.list {
		if c.val == "@authority" || c.val == "@target-uri" {
			host = true
		}
		if c.val != "signature-agent" {
			continue
		}
		o, err := agentOrigin(r.Headers["signature-agent"], c)
		if err != nil {
			return classify.Agent{}, err
		}
		origin = o
	}
	agent, ok := s.agents[origin]
	if !ok || !host {
		return classify.Agent{}, errUnverified
	}
	// The covered authority binds the signature to a site only if it is
	// the site the client reached. The Host header is the client's word;
	// the name it asked for in the TLS handshake is where it connected. A
	// signature made for another site, replayed here with that site in
	// Host, fails here.
	// The host must be one served here, and over tempeh's own TLS the name
	// the client connected to.
	site := hostname(authority(r.Host))
	sni := strings.TrimSuffix(strings.ToLower(r.TLS.SNI), ".")
	if s.Serves == nil || !s.Serves(site) || r.TLS.Source == "edge" && sni == "" || sni != "" && site != sni {
		return classify.Agent{}, errUnverified
	}
	created, _ := in.param("created")
	expires, _ := in.param("expires")
	keyid, _ := in.param("keyid")
	c, ok1 := created.(int64)
	e, ok2 := expires.(int64)
	kid, ok3 := keyid.(string)
	if !ok1 || !ok2 || !ok3 {
		return classify.Agent{}, errUnverified
	}
	if alg, ok := in.param("alg"); ok && alg != "ed25519" {
		return classify.Agent{}, errUnverified
	}
	now := s.now()
	const skew = time.Minute
	switch {
	case time.Unix(c, 0).After(now.Add(skew)), time.Unix(e, 0).Before(now.Add(-skew)), e < c,
		time.Duration(e-c)*time.Second > s.maxAge:
		return classify.Agent{}, errUnverified
	}
	key := s.key(origin, kid)
	if key == nil {
		return classify.Agent{}, errUnverified
	}
	base, err := signatureBase(r, in)
	if err != nil {
		return classify.Agent{}, err
	}
	if !ed25519.Verify(key, []byte(base), sig) {
		return classify.Agent{}, errUnverified
	}
	// A nonce seen before is a replayed request.
	if n, ok := in.param("nonce"); ok {
		if !s.fresh(origin+"\x00"+fmt.Sprint(n), time.Unix(e, 0).Add(skew)) {
			return classify.Agent{}, errUnverified
		}
	}
	return agent, nil
}

// agentOrigin returns the origin a covered signature-agent component names.
func agentOrigin(header string, comp sfItem) (string, error) {
	var value sfItem
	if k, ok := comp.param("key"); ok {
		d, err := parseDictionary(header)
		if err != nil {
			return "", err
		}
		found := false
		for _, m := range d {
			if m.key == k && !m.isList {
				value, found = m.item, true
			}
		}
		if !found {
			return "", errUnverified
		}
	} else {
		it, err := parseItem(header) // the legacy form, a bare string
		if err != nil {
			return "", err
		}
		value = it
	}
	if t, ok := value.param("type"); ok && t != sfToken("directory") {
		return "", errUnverified
	}
	s, ok := value.val.(string)
	if !ok {
		return "", errUnverified
	}
	return normalizeOrigin(s)
}

func normalizeOrigin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return "", errUnverified
	}
	return "https://" + strings.ToLower(u.Host), nil
}

// signatureBase builds the signature base (RFC 9421 section 2.5).
func signatureBase(r *engine.Request, in sfMember) (string, error) {
	var b strings.Builder
	for _, c := range in.list {
		name, ok := c.val.(string)
		if !ok {
			return "", errUnverified
		}
		v, err := componentValue(r, name, c)
		if err != nil {
			return "", err
		}
		b.WriteString(serializeItem(c) + ": " + v + "\n")
	}
	b.WriteString(`"@signature-params": ` + serializeInnerList(in.list, in.params))
	return b.String(), nil
}

func componentValue(r *engine.Request, name string, c sfItem) (string, error) {
	for _, p := range c.params {
		if p.key != "key" {
			return "", errUnverified // sf, bs, req, name: not supported
		}
	}
	scheme := r.Scheme // from X-Forwarded-Proto only when a trusted proxy sent it
	switch name {
	case "@method":
		return r.Method, nil
	case "@authority":
		return authority(r.Host), nil
	case "@scheme":
		return scheme, nil
	case "@path":
		return r.Path, nil
	case "@query":
		return "?" + r.Query, nil
	case "@request-target":
		return r.URI(), nil
	case "@target-uri":
		return scheme + "://" + authority(r.Host) + r.URI(), nil
	}
	if strings.HasPrefix(name, "@") || name != strings.ToLower(name) {
		return "", errUnverified
	}
	v, ok := r.Headers[name]
	if !ok {
		return "", errUnverified
	}
	v = strings.TrimSpace(v)
	if k, ok := c.param("key"); ok {
		d, err := parseDictionary(v)
		if err != nil {
			return "", err
		}
		for _, m := range d {
			if m.key == k {
				return serializeMember(m), nil
			}
		}
		return "", errUnverified
	}
	return v, nil
}

// authority is the host as signed: lowercase, without a default port.
func authority(host string) string {
	h := strings.ToLower(host)
	for _, p := range []string{":443", ":80"} {
		h = strings.TrimSuffix(h, p)
	}
	return h
}

// hostname is an authority without its port and trailing dot.
func hostname(a string) string {
	if h, _, err := net.SplitHostPort(a); err == nil {
		a = h
	}
	return strings.TrimSuffix(strings.Trim(a, "[]"), ".")
}

// fresh remembers a nonce until it expires and reports whether it is new.
func (s *Signatures) fresh(nonce string, until time.Time) bool {
	if s.Claim != nil {
		sum := sha256.Sum256([]byte(nonce))
		if isNew, err := s.Claim(hex.EncodeToString(sum[:16]), until); err == nil {
			return isNew
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if t, seen := s.nonces[nonce]; seen && now.Before(t) {
		return false
	}
	if len(s.nonces) >= 100_000 {
		for k, t := range s.nonces {
			if !now.Before(t) {
				delete(s.nonces, k)
			}
		}
		if len(s.nonces) >= 100_000 {
			return true // full of live nonces: accept rather than grow without bound
		}
	}
	s.nonces[nonce] = until
	return true
}

// key returns the agent's key with this id, starting a fetch of its
// directory if it is missing or stale.
func (s *Signatures) key(origin, kid string) ed25519.PublicKey {
	s.mu.Lock()
	ks := s.keys[origin]
	if ks == nil {
		ks = &keySet{}
		s.keys[origin] = ks
	}
	now := s.now()
	if !ks.loading && now.After(ks.until) {
		ks.loading = true
		go s.load(origin)
	}
	k, ok := ks.keys[kid]
	fetched := ks.fetched
	s.mu.Unlock()
	// The window is checked now, not only when the directory was read: a
	// key that expired since, or a directory not heard from for maxStale,
	// verifies nothing.
	if !ok || now.Sub(fetched) > maxStale || k.nbf != 0 && now.Unix() < k.nbf || k.exp != 0 && now.Unix() > k.exp {
		return nil
	}
	return k.key
}

// Refresh fetches the keys of every configured agent.
func (s *Signatures) Refresh(ctx context.Context) {
	for origin := range s.agents {
		s.mu.Lock()
		ks := s.keys[origin]
		if ks == nil {
			ks = &keySet{}
			s.keys[origin] = ks
		}
		busy := ks.loading
		ks.loading = true
		s.mu.Unlock()
		if !busy {
			s.loadCtx(ctx, origin)
		}
	}
}

func (s *Signatures) load(origin string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s.loadCtx(ctx, origin)
}

func (s *Signatures) loadCtx(ctx context.Context, origin string) {
	keys, err := s.fetch(ctx, origin)
	s.mu.Lock()
	defer s.mu.Unlock()
	ks := s.keys[origin]
	ks.loading = false
	now := s.now()
	switch {
	case err == nil:
		ks.keys, ks.fetched, ks.until, ks.err = keys, now, now.Add(time.Hour), nil
		return
	case errors.Is(err, errNoUsableKey), errors.Is(err, errDirectoryGone):
		// The agent answered: it has no key now (withdrawn, all expired,
		// or no directory). Its old keys verify nothing from here on.
		ks.keys, ks.fetched = keys, now
	}
	// Keep what we have (bounded by maxStale); try again in a few minutes.
	ks.until, ks.err = now.Add(5*time.Minute), err
	if s.log != nil {
		s.log.Warn("signature agent keys not loaded", "agent", origin, "err", err)
	}
}

func (s *Signatures) fetch(ctx context.Context, origin string) (map[string]agentKey, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", origin+DirectoryPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/http-message-signatures-directory+json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, fmt.Errorf("%s: %s: %w", req.URL, resp.Status, errDirectoryGone)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", req.URL, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return parseDirectory(data, s.now())
}

// parseDirectory reads the Ed25519 keys of a key directory (a JWK set),
// by JWK thumbprint, with their windows. Keys outside their nbf..exp window
// are left out; with none left it returns the empty set and errNoUsableKey.
func parseDirectory(data []byte, now time.Time) (map[string]agentKey, error) {
	var dir struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Nbf int64  `json:"nbf"`
			Exp int64  `json:"exp"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &dir); err != nil {
		return nil, err
	}
	keys := map[string]agentKey{}
	for _, k := range dir.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		if k.Nbf != 0 && now.Unix() < k.Nbf || k.Exp != 0 && now.Unix() > k.Exp {
			continue
		}
		keys[thumbprint(k.X)] = agentKey{key: ed25519.PublicKey(x), nbf: k.Nbf, exp: k.Exp}
	}
	if len(keys) == 0 {
		return keys, errNoUsableKey
	}
	return keys, nil
}

// thumbprint is the JWK SHA-256 thumbprint of an Ed25519 key (RFC 7638,
// RFC 8037 appendix A.3), the keyid Web Bot Auth uses.
func thumbprint(x string) string {
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
