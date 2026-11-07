package edge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/privacypass"
	"github.com/0x3e4/tempeh/internal/stats"
)

// tokenContext is the redemption context of the challenges a client gets
// in one window of challenge.private_tokens.max_age: bound, like a
// challenge, to its network, TLS fingerprint, User-Agent and host. A
// token fetched for one client is worth nothing to another, and tempeh
// keeps no state to check it: it computes the context again.
func (s *Server) tokenContext(req *engine.Request, window int64) []byte {
	m := hmac.New(sha256.New, *s.challengeKey.Load())
	m.Write([]byte("private-token\x00"))
	m.Write(binding(req))
	var w [8]byte
	binary.BigEndian.PutUint64(w[:], uint64(window))
	m.Write(w[:])
	return m.Sum(nil)
}

func (s *Server) tokenWindow(now time.Time) int64 {
	return now.Unix() / int64(s.cfg.Challenge.PrivateTokens.MaxAge/time.Second)
}

// tokenOrigin is the origin name a token is for: the host the request
// names.
func tokenOrigin(req *engine.Request) string { return stats.Host(req.Host) }

// offerTokens adds a PrivateToken challenge for each issuer whose keys are
// in to a challenge response, and reports whether it did: the response is
// then a 401, which is how Safari knows to fetch a token and try again.
func (s *Server) offerTokens(h http.Header, req *engine.Request, now time.Time) bool {
	offers := s.Tokens.Offers()
	if len(offers) == 0 {
		return false
	}
	ctx := s.tokenContext(req, s.tokenWindow(now))
	maxAge := strconv.Itoa(int(s.cfg.Challenge.PrivateTokens.MaxAge / time.Second))
	offered := false
	for _, o := range offers {
		ch, err := privacypass.Challenge{Issuer: o.Issuer, Context: ctx, Origins: []string{tokenOrigin(req)}}.Marshal()
		if err != nil {
			continue
		}
		h.Add("WWW-Authenticate", `PrivateToken challenge="`+privacypass.Encode(ch)+`", token-key="`+
			privacypass.Encode(o.Key.SPKI)+`", max-age="`+maxAge+`"`)
		offered = true
	}
	return offered
}

// redeemToken checks the Privacy Pass token a request carries: issued for
// a challenge tempeh made for this client in this or the last window, by
// one of the issuers, never seen before. The Authorization header goes no
// further: the upstream has no use for it.
func (s *Server) redeemToken(r *http.Request, req *engine.Request, now time.Time) bool {
	auth := r.Header.Get("Authorization")
	if s.Tokens == nil || !privacypass.IsPrivateToken(auth) {
		return false
	}
	r.Header.Del("Authorization")
	enc, _ := privacypass.TokenFrom(auth)
	raw, err := privacypass.Decode(enc)
	if err != nil {
		s.Counters.TokensRefused.Add(1)
		return false
	}
	tok, err := privacypass.ParseToken(raw)
	if err != nil {
		s.Counters.TokensRefused.Add(1)
		return false
	}
	window := s.tokenWindow(now)
	for _, issuer := range s.Tokens.Names() {
		for _, w := range []int64{window, window - 1} {
			ch, err := privacypass.Challenge{Issuer: issuer, Context: s.tokenContext(req, w), Origins: []string{tokenOrigin(req)}}.Marshal()
			if err != nil || sha256.Sum256(ch) != tok.ChallengeDigest {
				continue
			}
			for _, k := range s.Tokens.Keys(issuer) {
				if k.ID != tok.KeyID {
					continue
				}
				if tok.Verify(ch, k) == nil && s.tokenNonces.first(tok.Nonce, now) {
					s.Counters.TokensRedeemed.Add(1)
					return true
				}
			}
		}
	}
	s.Counters.TokensRefused.Add(1)
	return false
}

// nonces remembers the nonces of tokens redeemed, so none counts twice
// (on this worker; another worker refuses a token for its own client
// binding the same way, and the window ends it).
type nonces struct {
	mu   sync.Mutex
	seen map[[32]byte]time.Time
	ttl  time.Duration
	max  int
}

func newNonces(ttl time.Duration, max int) *nonces {
	return &nonces{seen: map[[32]byte]time.Time{}, ttl: ttl, max: max}
}

// first reports whether n was not seen before, and remembers it.
func (ns *nonces) first(n [32]byte, now time.Time) bool {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if until, ok := ns.seen[n]; ok && now.Before(until) {
		return false
	}
	if len(ns.seen) >= ns.max {
		for k, until := range ns.seen {
			if !now.Before(until) {
				delete(ns.seen, k)
			}
		}
		for k := range ns.seen {
			if len(ns.seen) < ns.max {
				break
			}
			delete(ns.seen, k)
		}
	}
	ns.seen[n] = now.Add(ns.ttl)
	return true
}
