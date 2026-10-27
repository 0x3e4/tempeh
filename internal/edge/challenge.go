package edge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"html/template"
	"math/bits"
	"net/http"
	"net/netip"
	"strings"
	"time"

	_ "embed"

	"github.com/0x3e4/tempeh/internal/engine"
)

// ChallengePath receives the answers to challenges. It is never forwarded.
const ChallengePath = "/.tempeh/challenge"

const (
	clearanceCookie = "tempeh_clearance"
	// challengeTTL is how long a client has to solve a challenge.
	challengeTTL = 10 * time.Minute
	macLen       = 16
)

// challengeOpts are the challenge settings a reload changes.
type challengeOpts struct {
	difficulty int
	ttl        time.Duration
}

// SetChallengeKey sets the key that signs challenges and clearances. Workers
// must share it, or a clearance from one is worthless at the other.
func (s *Server) SetChallengeKey(key []byte) {
	k := append([]byte(nil), key...)
	s.challengeKey.Store(&k)
}

func (s *Server) sign(label string, data []byte) []byte {
	m := hmac.New(sha256.New, *s.challengeKey.Load())
	m.Write([]byte(label))
	m.Write([]byte{0})
	m.Write(data)
	return m.Sum(nil)[:macLen]
}

// open checks the MAC of a token made by seal and returns its data.
func (s *Server) open(label, token string, size int) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != size+macLen {
		return nil, false
	}
	data := raw[:size]
	return data, hmac.Equal(raw[size:], s.sign(label, data))
}

func (s *Server) seal(label string, data []byte) string {
	return base64.RawURLEncoding.EncodeToString(append(data, s.sign(label, data)...))
}

// binding ties a challenge and its clearance to the client: the network
// it is in (/24, /64), its TLS fingerprint, its User-Agent and the host. A
// cookie copied into a script on another machine or with another TLS stack
// is worthless, and one solved proof of work does not clear a whole botnet.
func binding(req *engine.Request) []byte {
	h := sha256.New()
	if a, err := netip.ParseAddr(req.ClientIP); err == nil {
		bits := 64
		if a.Is4() {
			bits = 24
		}
		p, _ := a.Prefix(bits)
		h.Write([]byte(p.String()))
	}
	for _, v := range []string{req.TLS.JA4, req.Headers["user-agent"], strings.ToLower(req.Host)} {
		h.Write([]byte{0})
		h.Write([]byte(v))
	}
	return h.Sum(nil)[:16]
}

// A challenge token is: expiry (8), difficulty (1), random (12), binding
// (16), MAC. A clearance is: expiry (8), binding (16), MAC.
const (
	challengeSize = 8 + 1 + 12 + 16
	clearanceSize = 8 + 16
)

func (s *Server) newChallenge(req *engine.Request, difficulty int, now time.Time) string {
	data := make([]byte, challengeSize)
	binary.BigEndian.PutUint64(data, uint64(now.Add(challengeTTL).Unix()))
	data[8] = byte(difficulty)
	_, _ = rand.Read(data[9:21])
	copy(data[21:], binding(req))
	return s.seal("challenge", data)
}

// cleared reports whether the request carries a valid clearance.
func (s *Server) cleared(r *http.Request, req *engine.Request) bool {
	c, err := r.Cookie(clearanceCookie)
	if err != nil {
		return false
	}
	data, ok := s.open("clearance", c.Value, clearanceSize)
	if !ok || time.Now().Unix() > int64(binary.BigEndian.Uint64(data)) {
		return false
	}
	return hmac.Equal(data[8:], binding(req))
}

// clear turns a challenge decision into an allow for a client that solved
// one earlier. The trace keeps what it was cleared of.
func (s *Server) clear(r *http.Request, rc *reqCtx) {
	d := &rc.decision
	if d.Action != engine.ActionChallenge && d.ShadowAction != engine.ActionChallenge || !s.cleared(r, rc.req) {
		return
	}
	d.Matches = append(d.Matches, engine.Match{Rule: "challenge.clearance", Title: "solved a challenge earlier",
		Source: "challenge", Mode: engine.ModeEnforce, Action: engine.ActionAllow, Phase: engine.PhaseRequest.String()})
	if d.Action == engine.ActionChallenge {
		d.Action, d.Reason = engine.ActionAllow, "cleared by an earlier challenge ("+d.Reason+")"
	}
	if d.ShadowAction == engine.ActionChallenge {
		d.ShadowAction = engine.ActionAllow
	}
}

// solved checks an answer: the token is ours, still valid and was issued
// to this client, and SHA-256(token + nonce) starts with enough zero bits.
// It returns why not, or "".
func (s *Server) solved(req *engine.Request, token, nonce string, now time.Time) (why string) {
	data, ok := s.open("challenge", token, challengeSize)
	switch {
	case !ok:
		return "not a challenge of ours"
	case now.Unix() > int64(binary.BigEndian.Uint64(data)):
		return "expired"
	case !hmac.Equal(data[21:], binding(req)):
		return "issued to another client"
	case len(nonce) == 0 || len(nonce) > 16 || strings.Trim(nonce, "0123456789") != "":
		return "malformed nonce"
	case leadingZeros(sha256.Sum256([]byte(token+nonce))) < int(data[8]):
		return "wrong proof of work"
	}
	return ""
}

func leadingZeros(h [32]byte) int {
	n := 0
	for i := 0; i < len(h); i += 8 {
		z := bits.LeadingZeros64(binary.BigEndian.Uint64(h[i:]))
		n += z
		if z < 64 {
			break
		}
	}
	return n
}

// wantsPage reports whether the request is a browser navigation, which can
// show the challenge page. Other requests (fetches, API calls, form posts)
// cannot run it and get a plain 403.
func wantsPage(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" {
		return m == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

//go:embed challenge.html
var challengeHTML string

var challengePage = template.Must(template.New("challenge").Parse(challengeHTML))

// challenge answers a request that has to prove it runs in a browser.
func (s *Server) challenge(w http.ResponseWriter, r *http.Request, req *engine.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Tempeh-Request-Id", req.ID)
	if !wantsPage(r) {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Open this address in a browser to continue.\nReference: " + req.ID + "\n"))
		return
	}
	opts := s.limits.Load().challenge
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	n := base64.RawStdEncoding.EncodeToString(nonce)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+n+"'; style-src 'nonce-"+n+"'; "+
		"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusForbidden)
	if r.Method == http.MethodHead {
		return
	}
	_ = challengePage.Execute(w, map[string]any{
		"Nonce": n, "Token": s.newChallenge(req, opts.difficulty, time.Now()),
		"Difficulty": opts.difficulty, "Path": ChallengePath, "Reference": req.ID,
	})
}

// answerChallenge takes the answer to a challenge and, if it is right,
// sets the clearance cookie. The page then reloads itself.
func (s *Server) answerChallenge(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	d := &rc.decision
	if r.Method != http.MethodPost {
		h.Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		d.Action, d.Reason = engine.ActionBlock, "challenge answer: not a POST"
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		// Another site making the visitor's browser post here: refuse,
		// without the block (and its penalty) a wrong answer gets.
		w.WriteHeader(http.StatusForbidden)
		d.Action, d.Reason = engine.ActionChallenge, "challenge answer: sent from another site"
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		d.Action, d.Reason = engine.ActionBlock, "challenge answer: malformed"
		return
	}
	now := time.Now()
	why := s.solved(rc.req, r.PostForm.Get("token"), r.PostForm.Get("nonce"), now)
	switch why {
	case "":
	case "expired":
		// Took too long, or a tab left open: the page gets a new one.
		w.WriteHeader(http.StatusConflict)
		d.Action, d.Reason = engine.ActionChallenge, "challenge answer: expired"
		return
	default:
		s.Counters.ChallengesFailed.Add(1)
		w.WriteHeader(http.StatusForbidden)
		d.Action, d.Reason = engine.ActionBlock, "challenge answer: "+why
		return
	}
	ttl := s.limits.Load().challenge.ttl
	data := make([]byte, clearanceSize)
	binary.BigEndian.PutUint64(data, uint64(now.Add(ttl).Unix()))
	copy(data[8:], binding(rc.req))
	http.SetCookie(w, &http.Cookie{Name: clearanceCookie, Value: s.seal("clearance", data), Path: "/",
		MaxAge: int(ttl / time.Second), HttpOnly: true, Secure: s.https(r, rc), SameSite: http.SameSiteLaxMode})
	w.WriteHeader(http.StatusNoContent)
	s.Counters.ChallengesSolved.Add(1)
	d.Action, d.Reason = engine.ActionAllow, "challenge solved"
}

// https reports whether the client reached us over HTTPS, here or at a
// trusted proxy in front.
func (s *Server) https(r *http.Request, rc *reqCtx) bool {
	return r.TLS != nil || rc.trustedPeer && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// withoutClearance removes the clearance cookie from Cookie header lines,
// so the upstream never sees it.
func withoutClearance(lines []string) []string {
	var out []string
	for _, line := range lines {
		if !strings.Contains(line, clearanceCookie) {
			out = append(out, line)
			continue
		}
		var keep []string
		for _, c := range strings.Split(line, ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(c), "=")
			if name != clearanceCookie {
				keep = append(keep, strings.TrimSpace(c))
			}
		}
		if len(keep) > 0 {
			out = append(out, strings.Join(keep, "; "))
		}
	}
	return out
}
