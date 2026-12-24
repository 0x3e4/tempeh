package edge

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/bits"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/fingerprint"
	"github.com/0x3e4/tempeh/internal/onion"
	"github.com/0x3e4/tempeh/internal/page"
)

// ChallengePath receives the answers to challenges. It is never forwarded.
const ChallengePath = "/.tempeh/challenge"

const (
	clearanceCookie = "tempeh_clearance" // the default name, challenge.cookie
	// challengeTTL is how long a client has to solve a challenge.
	challengeTTL = 10 * time.Minute
	macLen       = 16
)

// challengeOpts are the challenge settings a reload changes.
type challengeOpts struct {
	difficulty int
	maxDiff    int // challenge.max_difficulty
	step       int // challenge.difficulty_step: points of score per extra bit
	ttl        time.Duration
	work, wait bool // the proof of work, the wait without JavaScript
	waitFor    time.Duration
	checks     string // challenge.checks: enforce, shadow or off
}

func newChallengeOpts(cfg *config.Config) challengeOpts {
	c := cfg.Challenge
	o := challengeOpts{difficulty: c.Difficulty, maxDiff: c.MaxDifficulty, step: c.DifficultyStep, ttl: c.TTL, work: c.Method != "wait",
		wait: c.Method == "wait" || c.Method == "either", waitFor: c.Wait, checks: c.Checks}
	if o.checks == "" {
		o.checks = "enforce" // a hand-made config
	}
	if o.waitFor < time.Second {
		o.waitFor = 5 * time.Second
	}
	return o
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
// A Tor circuit is bound by itself: every Tor Browser sends the same
// User-Agent, and its /64 holds every onion visitor.
//
// Of the TLS hello it takes what stays the same for one browser
// (fingerprint.Software): the next connection resumes the TLS session and
// says another JA4. Where a proxy hands on the JA4 alone, that is its cipher
// suites. Over HTTP/3 a browser says another hello, so the first byte names
// the transport: what was given over the other one says nothing about this
// client, for or against it.
func binding(req *engine.Request) []byte {
	b := make([]byte, 1, bindingSize)
	if fingerprint.OverQUIC(req.TLS.JA4) {
		b[0] = 1
	}
	h := sha256.New()
	if a, err := netip.ParseAddr(req.ClientIP); err == nil {
		a = a.Unmap()
		bits := 64
		if a.Is4() {
			bits = 24
		}
		p := onion.Prefix(a, bits)
		h.Write([]byte(p.String()))
	}
	software := fingerprint.Software(req.TLS.JA4, req.TLS.JA4R, req.TLS.GREASE)
	for _, v := range []string{software, req.Headers["user-agent"], strings.ToLower(req.Host)} {
		h.Write([]byte{0})
		h.Write([]byte(v))
	}
	return append(b, h.Sum(nil)[:16]...)
}

// bindingSize: the transport (1) and the hash (16).
const bindingSize = 1 + 16

// An entry of a cookie that a client earns over each transport for itself
// (the clearance, the visitor cookie): a time (8) and the binding.
type entry []byte

const entrySize = 8 + bindingSize

func newEntry(req *engine.Request, t time.Time) entry {
	e := make(entry, 8, entrySize)
	binary.BigEndian.PutUint64(e, uint64(t.Unix()))
	return append(e, binding(req)...)
}

func (e entry) time() time.Time  { return time.Unix(int64(binary.BigEndian.Uint64(e)), 0) }
func (e entry) transport() byte  { return e[8] }
func (e entry) of(b []byte) bool { return hmac.Equal(e[8:], b) }

// openEntries returns the entries of a cookie sealed as label, one or two,
// or none when it is not ours.
func (s *Server) openEntries(label, token string) []entry {
	for n := 1; n <= 2; n++ {
		if data, ok := s.open(label, token, n*entrySize); ok {
			es := []entry{data[:entrySize]}
			if n == 2 {
				es = append(es, data[entrySize:])
			}
			return es
		}
	}
	return nil
}

// sealEntries seals e with what the cookie before it holds of the other
// transport: a browser that goes back and forth between HTTP/2 and HTTP/3
// keeps what it earned over each.
func (s *Server) sealEntries(label string, e entry, before []entry) string {
	data := slices.Clone(e)
	for _, o := range before {
		if o.transport() != e.transport() {
			data = append(data, o...)
			break
		}
	}
	return s.seal(label, data)
}

// A challenge token is: expiry (8), difficulty (1: the bits, and harderRound
// for the second round the browser checks ask for), random (12), binding,
// MAC. A wait token is: the earliest answer (8), expiry (8), binding, MAC.
// A clearance is: an entry (its time the expiry) for each transport it was
// earned over, MAC.
const (
	challengeSize = 8 + 1 + 12 + bindingSize
	waitSize      = 8 + 8 + bindingSize
)

// outdated reports whether a token is one a tempeh before 0.55 gave out:
// its binding was a byte shorter. It is ours and good for nothing now, as one
// that expired. Only for a page open during the update, or a worker not
// updated yet; can go in a later release.
func (s *Server) outdated(label, token string, size int) bool {
	_, ok := s.open(label, token, size-1)
	return ok
}

// harderRound marks the difficulty byte of a challenge the browser checks
// asked for again, harder: it is not asked for a third time.
const harderRound = 0x80

func (s *Server) newChallenge(req *engine.Request, difficulty int, harder bool, now time.Time) string {
	data := make([]byte, challengeSize)
	binary.BigEndian.PutUint64(data, uint64(now.Add(challengeTTL).Unix()))
	data[8] = byte(difficulty & 0x7f)
	if harder {
		data[8] |= harderRound
	}
	_, _ = rand.Read(data[9:21])
	copy(data[21:], binding(req))
	return s.seal("challenge", data)
}

// newWait makes the token of a wait: the page moves on with it after wait,
// and an answer before that is refused.
func (s *Server) newWait(req *engine.Request, wait time.Duration, now time.Time) string {
	data := make([]byte, waitSize)
	binary.BigEndian.PutUint64(data, uint64(now.Add(wait).Unix()))
	binary.BigEndian.PutUint64(data[8:], uint64(now.Add(challengeTTL).Unix()))
	copy(data[16:], binding(req))
	return s.seal("wait", data)
}

// clearances are the clearances a request carries that have not run out,
// its own or not.
func (s *Server) clearances(r *http.Request, now time.Time) []entry {
	c, err := r.Cookie(s.limits.Load().clearanceName)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(s.openEntries("clearance", c.Value), func(e entry) bool { return now.Unix() > e.time().Unix() })
}

// cleared reports whether the request carries a valid clearance.
func (s *Server) cleared(r *http.Request, req *engine.Request) bool {
	b := binding(req)
	return slices.ContainsFunc(s.clearances(r, time.Now()), func(e entry) bool { return e.of(b) })
}

// clearedElsewhere reports whether the request carries a clearance earned
// over the other transport only: a browser that took up HTTP/3 since, or
// fell back from it. It solves one more challenge, and then has both.
func (s *Server) clearedElsewhere(r *http.Request, req *engine.Request, now time.Time) bool {
	es, on := s.clearances(r, now), binding(req)[0]
	return len(es) > 0 && !slices.ContainsFunc(es, func(e entry) bool { return e.transport() == on })
}

// clearDecision turns a challenge decision d into an allow for a client
// that solved one earlier. The trace keeps what it was cleared of.
func (s *Server) clearDecision(rc *reqCtx, d *engine.Decision) {
	// Noted too where only a rule in shadow matched: what it would have
	// done enforced is worked out from the matches (internal/rollout), and
	// a challenge it would have made is spared a cleared client.
	if !rc.cleared || d.Action != engine.ActionChallenge && d.ShadowAction != engine.ActionChallenge && !shadowMatched(d) {
		return
	}
	rule, title, reason := "challenge.clearance", "solved a challenge earlier", "cleared by an earlier challenge"
	if rc.privateToken {
		rule, title, reason = "challenge.private_token", "redeemed a Privacy Pass token", "cleared by a Privacy Pass token"
	}
	d.Matches = append(d.Matches, engine.Match{Rule: rule, Title: title,
		Source: "challenge", Mode: engine.ModeEnforce, Action: engine.ActionAllow, Phase: engine.PhaseRequest.String()})
	if d.Action == engine.ActionChallenge {
		d.Action, d.Reason = engine.ActionAllow, reason+" ("+d.Reason+")"
	}
	if d.ShadowAction == engine.ActionChallenge {
		d.ShadowAction = engine.ActionAllow
	}
}

// shadowMatched says whether a rule in shadow matched d.
func shadowMatched(d *engine.Decision) bool {
	for _, m := range d.Matches {
		if m.Mode == engine.ModeShadow && !m.Overruled {
			return true
		}
	}
	return false
}

// otherTransport: the page came over HTTP/2 and its answer over HTTP/3, as a
// browser does once it knows of it, or the other way round. Whether that is
// one client cannot be told, so the answer earns nothing; but it is no wrong
// one either, and the page gets a new challenge.
const otherTransport = "sent over another transport than the challenge"

// solved checks an answer: the token is ours, still valid and was issued
// to this client, and SHA-256(token + nonce) starts with enough zero bits.
// It returns why not, or "".
func (s *Server) solved(req *engine.Request, token, nonce string, now time.Time) (why string) {
	data, ok := s.open("challenge", token, challengeSize)
	switch {
	case !ok && s.outdated("challenge", token, challengeSize):
		return "expired"
	case !ok:
		return "not a challenge of ours"
	case now.Unix() > int64(binary.BigEndian.Uint64(data)):
		return "expired"
	case data[21] != binding(req)[0]:
		return otherTransport
	case !hmac.Equal(data[21:], binding(req)):
		return "issued to another client"
	case len(nonce) == 0 || len(nonce) > 16 || strings.Trim(nonce, "0123456789") != "":
		return "malformed nonce"
	case leadingZeros(sha256.Sum256([]byte(token+nonce))) < int(data[8]&0x7f):
		return "wrong proof of work"
	}
	return ""
}

// waited checks the answer to a wait: the token is ours, still valid,
// issued to this client, and the client waited. It returns why not, or "".
func (s *Server) waited(req *engine.Request, token string, now time.Time) (why string) {
	data, ok := s.open("wait", token, waitSize)
	switch {
	case !ok && s.outdated("wait", token, waitSize):
		return "expired"
	case !ok:
		return "not a challenge of ours"
	case now.Unix() > int64(binary.BigEndian.Uint64(data[8:])):
		return "expired"
	case data[16] != binding(req)[0]:
		return otherTransport
	case !hmac.Equal(data[16:], binding(req)):
		return "issued to another client"
	case now.Unix() < int64(binary.BigEndian.Uint64(data)):
		return "came back before the wait was over"
	}
	return ""
}

// localPath returns to if it is a path on this site, else "/": the answer
// to a wait redirects there and must not lead anywhere else. Browsers read
// a backslash as a slash and drop tabs and newlines, so neither may appear.
func localPath(to string) string {
	if len(to) > 4096 || !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") ||
		strings.ContainsFunc(to, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
		return "/"
	}
	if u, err := url.Parse(to); err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return to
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

// showsDocument reports whether the answer becomes the page the browser
// shows, whatever the method: a navigation (a form posted too), or a
// document a service worker fetched for one. tempeh's own blocked and error
// pages go to these; the challenge needs a GET it can repeat.
func showsDocument(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "document", "iframe", "frame":
		return true
	}
	return r.Header.Get("Sec-Fetch-Mode") == "navigate" || wantsPage(r)
}

// challenge answers a request that has to prove it runs in a browser,
// with a proof of work of difficulty bits (difficultyFor). With tokens,
// it also offers the Privacy Pass issuers' challenges: a 401 then, which
// Safari answers with a token on its own; the page is there for everyone
// else, and for Safari when it gets none.
func (s *Server) challenge(w http.ResponseWriter, r *http.Request, req *engine.Request, difficulty int, tokens bool) {
	h := w.Header()
	h.Set("Cache-Control", "no-store, no-transform")
	h.Set("X-Tempeh-Request-Id", req.ID)
	status := http.StatusForbidden
	if tokens && s.Tokens != nil && s.offerTokens(h, req, time.Now()) {
		status = http.StatusUnauthorized
	}
	if !wantsPage(r) {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("Open this address in a browser to continue.\nReference: " + req.ID + "\n"))
		return
	}
	lim := s.limits.Load()
	opts := lim.challenge
	nonce := page.Nonce()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", page.CSP(nonce, opts.work, false))
	h.Set("Referrer-Policy", "no-referrer")
	s.pageHeaders(h, req) // a Tor exit's visitor can take the onion service instead; NEL
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	now := time.Now()
	ch := &page.Challenge{Path: ChallengePath, Again: s.clearedElsewhere(r, req, now)}
	if opts.work {
		ch.Token, ch.Difficulty = s.newChallenge(req, difficulty, false, now), difficulty
		ch.Checks = opts.checks != "off"
	}
	if opts.wait {
		ch.Wait = int(opts.waitFor / time.Second)
		ch.Refresh = ChallengePath + "?wait=" + s.newWait(req, opts.waitFor, now) + "&to=" + url.QueryEscape(localPath(r.URL.RequestURI()))
	}
	_ = s.theme(lim, r.Host).In(r.Header.Get("Accept-Language")).Render(w, page.Page{Nonce: nonce, Reference: req.ID, Challenge: ch})
}

// answerChallenge takes the answer to a challenge and, if it is right,
// sets the clearance cookie. The page then reloads itself.
func (s *Server) answerChallenge(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Query().Has("wait") {
		s.answerWait(w, r, rc)
		return
	}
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
	token := r.PostForm.Get("token")
	now := time.Now()
	why := s.solved(rc.req, token, r.PostForm.Get("nonce"), now)
	switch why {
	case "":
	case "expired", otherTransport:
		// Took too long, a tab left open, or HTTP/3 taken up in between:
		// the page gets a new one.
		w.WriteHeader(http.StatusConflict)
		d.Action, d.Reason = engine.ActionChallenge, "challenge answer: "+why
		return
	default:
		s.Counters.ChallengesFailed.Add(1)
		w.WriteHeader(http.StatusForbidden)
		d.Action, d.Reason = engine.ActionBlock, "challenge answer: "+why
		return
	}
	if mode := s.limits.Load().challenge.checks; mode != "off" && s.checkBrowser(w, r, rc, token, mode, now) {
		return
	}
	s.setClearance(w, r, rc, now)
	w.WriteHeader(http.StatusNoContent)
	s.Counters.ChallengesSolved.Add(1)
	d.Action, d.Reason = engine.ActionAllow, "challenge solved"
}

// answerWait takes the answer to a wait, the page's own reload: right, it
// sets the clearance cookie and sends the browser back where it was going.
func (s *Server) answerWait(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	d := &rc.decision
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		// A link from another site: no clearance, and no penalty either.
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		d.Action, d.Reason = engine.ActionChallenge, "challenge answer: sent from another site"
		return
	}
	q := r.URL.Query()
	to := localPath(q.Get("to"))
	now := time.Now()
	why := s.waited(rc.req, q.Get("wait"), now)
	switch {
	case why == "" && s.limits.Load().challenge.wait:
	case why == "" || why == "expired" || why == otherTransport:
		// A tab left open, HTTP/3 taken up in between, or the wait turned
		// off since: back to the page, which shows a fresh challenge.
		h.Set("Location", to)
		w.WriteHeader(http.StatusSeeOther)
		d.Action, d.Reason = engine.ActionChallenge, "challenge answer: "+cmp.Or(why, "expired")
		return
	default:
		s.Counters.ChallengesFailed.Add(1)
		d.Action, d.Reason = engine.ActionBlock, "challenge answer: "+why
		s.deny(w, r, rc.req)
		return
	}
	s.setClearance(w, r, rc, now)
	h.Set("Location", to)
	w.WriteHeader(http.StatusSeeOther)
	s.Counters.ChallengesSolved.Add(1)
	d.Action, d.Reason = engine.ActionAllow, "challenge solved (wait)"
}

// setClearance sets the cookie that turns the client's challenges into
// allows until it expires.
func (s *Server) setClearance(w http.ResponseWriter, r *http.Request, rc *reqCtx, now time.Time) {
	lim := s.limits.Load()
	ttl := lim.challenge.ttl
	token := s.sealEntries("clearance", newEntry(rc.req, now.Add(ttl)), s.clearances(r, now))
	http.SetCookie(w, &http.Cookie{Name: lim.clearanceName, Value: token, Path: "/",
		MaxAge: int(ttl / time.Second), HttpOnly: true, Secure: s.https(r, rc), SameSite: http.SameSiteLaxMode})
}

// https reports whether the client reached us over HTTPS, here or at a
// trusted proxy in front.
func (s *Server) https(r *http.Request, rc *reqCtx) bool {
	return r.TLS != nil || rc.trustedPeer && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// withoutOwnCookies removes tempeh's cookies (the clearance, the visitor
// cookie and a sticky cookie, by their configured names) from Cookie header
// lines, so the upstream never sees them.
func withoutOwnCookies(lines []string, prefix string, names ...string) []string {
	var out []string
	for _, line := range lines {
		if !slices.ContainsFunc(names, func(n string) bool { return strings.Contains(line, n) }) && (prefix == "" || !strings.Contains(line, prefix)) {
			out = append(out, line)
			continue
		}
		var keep []string
		for _, c := range strings.Split(line, ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(c), "=")
			if !slices.Contains(names, name) && (prefix == "" || !strings.HasPrefix(name, prefix)) {
				keep = append(keep, strings.TrimSpace(c))
			}
		}
		if len(keep) > 0 {
			out = append(out, strings.Join(keep, "; "))
		}
	}
	return out
}

// difficultyFor is the proof of work a request with this score gets:
// challenge.difficulty, one bit more (twice the hashes) for every
// challenge.difficulty_step points, up to challenge.max_difficulty. A
// client the rules hold riskier pays more for each clearance, and so does
// a scraper that rotates addresses and has to solve one for each.
func (o challengeOpts) difficultyFor(score int) int {
	if o.step <= 0 || score <= 0 || o.maxDiff <= o.difficulty {
		return o.difficulty
	}
	return min(o.difficulty+score/o.step, o.maxDiff)
}

// The browser checks' second round: four bits more, sixteen times the
// work, up to maxHarder.
const (
	harderBits = 4
	maxHarder  = 24
)

// checkBrowser judges what the challenge page measured, once the proof of
// work is right (see judgeBrowser). Automation refuses the answer, as a
// wrong one is refused; what does not add up asks for a second proof of
// work, harder, which a person's browser does in a few seconds more and a
// fleet pays for on every address. The second round is not asked for
// again: what did not add up is recorded, and the answer counts. In shadow
// mode only the trace says what it would have done. It reports whether it
// answered.
func (s *Server) checkBrowser(w http.ResponseWriter, r *http.Request, rc *reqCtx, token, mode string, now time.Time) bool {
	automation, odd := judgeBrowser(rc.req, r.PostForm.Get("checks"))
	if len(automation) == 0 && len(odd) == 0 {
		return false
	}
	d := &rc.decision
	enforce := mode == "enforce"
	m := engine.Match{Source: "challenge", Mode: engine.ModeEnforce, Phase: engine.PhaseRequest.String()}
	if !enforce {
		m.Mode = engine.ModeShadow
	}
	difficulty, harder := s.challengeRound(token)
	switch {
	case len(automation) > 0:
		m.Rule, m.Title, m.Action = "challenge.automation", "a browser under automation: "+strings.Join(automation, "; "), engine.ActionBlock
		d.Matches = append(d.Matches, m)
		if !enforce {
			d.ShadowAction = engine.ActionBlock
			return false
		}
		s.Counters.ChallengesFailed.Add(1)
		s.Counters.ChallengesAutomated.Add(1)
		w.WriteHeader(http.StatusForbidden)
		d.Action, d.ShadowAction, d.Reason = engine.ActionBlock, engine.ActionBlock, "challenge answer: automation ("+strings.Join(automation, "; ")+")"
		return true
	case harder:
		m.Rule, m.Title, m.Action = "challenge.checks", "did a harder proof of work for: "+strings.Join(odd, "; "), engine.ActionAllow
		d.Matches = append(d.Matches, m)
		return false
	}
	m.Rule, m.Title, m.Action = "challenge.checks", "asked for a harder proof of work: "+strings.Join(odd, "; "), engine.ActionChallenge
	d.Matches = append(d.Matches, m)
	if !enforce {
		d.ShadowAction = engine.ActionChallenge
		return false
	}
	next := max(difficulty, min(difficulty+harderBits, maxHarder))
	h := w.Header()
	h.Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusPreconditionRequired)
	_ = json.NewEncoder(w).Encode(struct {
		Token      string `json:"token"`
		Difficulty int    `json:"difficulty"`
	}{s.newChallenge(rc.req, next, true, now), next})
	s.Counters.ChallengesHarder.Add(1)
	d.Action, d.Reason = engine.ActionChallenge, fmt.Sprintf("challenge answer: a harder proof of work (%d bits) for: %s", next, strings.Join(odd, "; "))
	return true
}

// challengeRound is the difficulty of a challenge token solved() took, and
// whether it is the second, harder round.
func (s *Server) challengeRound(token string) (difficulty int, harder bool) {
	data, ok := s.open("challenge", token, challengeSize)
	if !ok {
		return 0, false
	}
	return int(data[8] & 0x7f), data[8]&harderRound != 0
}
