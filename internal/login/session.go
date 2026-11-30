package login

// Sessions: what happens after a login. A credential stuffer that gets in
// hands the account to a harvester, which reads the account's data while
// logged in; tempeh saw the login, and follows the session it started to
// the requests that carry it.
//
// A session is the cookie the answer to a good login set, or the answer to
// an identity provider's callback (SessionPath). tempeh keeps an HMAC of the
// cookie, never the cookie, and keeps the account's pseudonym in memory
// only: the event log carries the session's pseudonym and what the rules
// saw of it, and the other workers find the account from the login's own
// event. A cookie that two clients or two accounts got the same value of,
// or that many browsers carry, is no session (a consent cookie, a load
// balancer's, a "remember me" on two devices) and is left alone.

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// SessionPath is an answer that starts a session without a login of
// tempeh's: the callback an identity provider sends people back to, where
// the app sets its own cookie. Its sessions have no account.
type SessionPath struct {
	Host   string `yaml:"host"`   // optional; *.domain for the subdomains
	Path   string `yaml:"path"`   // the normalized path
	Method string `yaml:"method"` // default GET
}

// Check validates the path and fills in its defaults.
func (p *SessionPath) Check() error {
	if !validPath.MatchString(p.Path) {
		return fmt.Errorf("login.sessions: path %q must start with /", p.Path)
	}
	if p.Method == "" {
		p.Method = "GET"
	}
	p.Method = strings.ToUpper(p.Method)
	p.Host = strings.ToLower(p.Host)
	return nil
}

// Ways a session starts (engine.SessionInfo.Via).
const (
	ViaLogin    = "login"
	ViaCallback = "callback"
)

const (
	maxSessions     = 100_000
	maxShared       = 10_000
	maxSessionNames = 64 // cookie names that started sessions, all hosts
	maxStarted      = 4  // sessions one answer starts
	maxSetCookies   = 32 // Set-Cookie headers one answer is read for
	maxCandidates   = 8  // cookies of a request looked up: each costs an HMAC
	// A session id is long and random; a shorter value is a setting
	// (lang=en, consent=1) many clients share.
	minSessionValue = 16
	maxSessionValue = 4096
	maxCookieName   = 64
	// A cookie carried by more User-Agents or addresses than a session's
	// owner and a thief is one many clients get: a load balancer's.
	maxSessionUAs     = 3
	maxSessionClients = 8
	// The callback's answers one address starts sessions with per window:
	// a callback answers a request without a valid state with a cookie too.
	maxCallbackStarts = 20
	// How long the cookie a session moved off still counts: requests sent
	// before the answer that set the new one.
	retireAfter = time.Minute
)

type session struct {
	name, path, domain   string // the cookie; path and domain "" when not known (taken over)
	origin               string // the pseudonym it started as: a session moved is still one
	account, client, via string
	swarm                string // the login's: its failures tell a stuffer's session
	dev                  device
	start                time.Time
	until                time.Time // a cookie the session moved off: until then
	uas, clients         []uint64  // the User-Agents and addresses that carried it
	unusual              []string  // what was unusual about the login that started it
}

// MarkSessions notes what was unusual about the good login that started
// the sessions (StartSessions' "cookie=pseudonym", as the event log has
// them): the requests that carry one say so (session.login_unusual).
func (t *Tracker) MarkSessions(started, unusual []string) {
	if !t.SessionsOn() || len(unusual) == 0 {
		return
	}
	s := t.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range started[:min(len(started), maxStarted)] {
		_, id, ok := strings.Cut(st, "=")
		if ss := s.m[id]; ok && ss != nil {
			ss.unusual = slices.Clone(unusual[:min(len(unusual), 4)])
		}
	}
}

// Device is what stays the same of a browser from its login to the pages
// after it: its User-Agent, and its TLS fingerprint. The swarm does not:
// a login's POST sends other headers than the pages do.
type Device struct{ UA, JA4 string }

// device keeps a session's Device as fingerprints, 0 for not seen yet.
type device struct {
	ua  uint64
	ja4 [2]uint64 // over TCP, over QUIC
}

func fingerprint(s string) uint64 {
	if s == "" {
		return 0
	}
	h := fnv.New64a()
	h.Write([]byte(s))
	return max(h.Sum64(), 1)
}

// deviceJA4 is what of a JA4 stays the same for one browser: the protocol,
// the TLS version and the cipher suites it offers. The extensions do not:
// a resumed session adds pre_shared_key, and a WebSocket offers another
// ALPN. A browser's JA4 over QUIC (HTTP/3, which it takes up after the
// login) is another than over TCP, so the protocol picks its slot.
func deviceJA4(ja4 string) (string, int) {
	slot := 0
	if strings.HasPrefix(ja4, "q") {
		slot = 1
	}
	a, rest, ok := strings.Cut(ja4, "_")
	b, _, _ := strings.Cut(rest, "_")
	if !ok || len(a) != 10 || b == "" {
		return ja4, slot
	}
	return a[:3] + a[4:6] + "_" + b, slot
}

func newDevice(d Device) device {
	var dev device
	dev.see(d)
	return dev
}

// see says whether a request's Device is another than the session's, and
// keeps what the session had not seen of it yet, unless it is another.
func (d *device) see(r Device) (changed bool) {
	key, i := deviceJA4(r.JA4)
	ua, ja4 := fingerprint(r.UA), fingerprint(key)
	changed = ua != 0 && d.ua != 0 && ua != d.ua || ja4 != 0 && d.ja4[i] != 0 && ja4 != d.ja4[i]
	if !changed {
		d.ua = cmp.Or(d.ua, ua)
		d.ja4[i] = cmp.Or(d.ja4[i], ja4)
	}
	return changed
}

type sessions struct {
	ttl   time.Duration
	paths []*SessionPath
	// names are the cookies that started sessions: read by every request
	// with cookies, without the lock, and copied when one is added.
	names atomic.Pointer[map[string]bool]

	mu     sync.Mutex
	m      map[string]*session  // by pseudonym
	shared map[string]time.Time // pseudonyms many got: no sessions, until then

	// The accounts (a session without one: the session) used per client
	// and per swarm over the window; the sessions callbacks started per
	// client.
	clients, swarms, callbacks table
}

// WithSessions follows the sessions good logins and the paths' answers
// start, for ttl each. Call it before the tracker counts.
func (t *Tracker) WithSessions(ttl time.Duration, paths []SessionPath) *Tracker {
	if ttl <= 0 {
		return t
	}
	s := &sessions{ttl: ttl, m: map[string]*session{}, shared: map[string]time.Time{}}
	s.names.Store(&map[string]bool{})
	for i := range paths {
		s.paths = append(s.paths, &paths[i])
	}
	s.clients.init(t.window, 1, maxKeys)
	s.swarms.init(t.window, 1, maxKeys)
	s.callbacks.init(t.window, 1, maxKeys)
	t.sess = s
	return t
}

// SessionsOn says whether the tracker follows sessions.
func (t *Tracker) SessionsOn() bool { return t != nil && t.sess != nil }

// SessionTTL is how long a session is followed, 0 when they are not.
func (t *Tracker) SessionTTL() time.Duration {
	if !t.SessionsOn() {
		return 0
	}
	return t.sess.ttl
}

// MatchSessionPath says whether a request is for a path whose answer
// starts a session.
func (t *Tracker) MatchSessionPath(host, method, path string) bool {
	if !t.SessionsOn() {
		return false
	}
	for _, p := range t.sess.paths {
		if matchesAt(p.Host, p.Method, p.Path, host, method, path) {
			return true
		}
	}
	return false
}

// sessionID is a cookie's pseudonym: an HMAC with the login key, apart
// from the accounts' by its prefix.
func (t *Tracker) sessionID(name, value string) string {
	m := hmac.New(sha256.New, t.key)
	m.Write([]byte("session\x00" + name + "\x00" + value))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

func sessionLike(value string) bool {
	return len(value) >= minSessionValue && len(value) <= maxSessionValue
}

// deleted says whether a Set-Cookie ends the cookie.
func deleted(c *http.Cookie, now time.Time) bool {
	return c.Value == "" || c.MaxAge < 0 || !c.Expires.IsZero() && c.Expires.Before(now)
}

// StartSessions registers the sessions an answer starts: a good login's
// (account its pseudonym, ViaLogin) or a session path's (no account,
// ViaCallback). It returns them as "cookie=pseudonym", for the event log:
// the other workers learn there which cookies to look at. HttpOnly cookies
// come first: a session's is, a CSRF token for scripts to read is not.
func (t *Tracker) StartSessions(setCookies []string, account, client, swarm string, dev Device, via string, now time.Time) []string {
	if !t.SessionsOn() {
		return nil
	}
	if via == ViaCallback {
		account = ""
		if t.sess.callbacks.add(client, "", now, false); t.callbackStarts(client, now) > maxCallbackStarts {
			return nil
		}
	}
	var cookies []*http.Cookie
	for _, sc := range setCookies[:min(len(setCookies), maxSetCookies)] {
		c, err := http.ParseSetCookie(sc)
		if err != nil || len(c.Name) > maxCookieName || deleted(c, now) || !sessionLike(c.Value) {
			continue
		}
		cookies = append(cookies, c)
	}
	slices.SortStableFunc(cookies, func(a, b *http.Cookie) int {
		switch {
		case a.HttpOnly == b.HttpOnly:
			return 0
		case a.HttpOnly:
			return -1
		}
		return 1
	})
	var started []string
	for _, c := range cookies[:min(len(cookies), maxStarted)] {
		id := t.sessionID(c.Name, c.Value)
		t.sess.start(id, newSession(c.Name, c.Path, c.Domain, id, account, client, swarm, dev, via, now), now)
		started = append(started, c.Name+"="+id)
	}
	return started
}

// newSession is a session as its login started it: the login's address
// and User-Agent are the first that carried it.
func newSession(name, path, domain, id, account, client, swarm string, dev Device, via string, now time.Time) *session {
	ss := &session{name: name, path: path, domain: strings.ToLower(domain), origin: id, account: account,
		client: client, swarm: swarm, dev: newDevice(dev), via: via, start: now}
	if v := fingerprint(client); v != 0 {
		ss.clients = []uint64{v}
	}
	if v := fingerprint(dev.UA); v != 0 {
		ss.uas = []uint64{v}
	}
	return ss
}

func (t *Tracker) callbackStarts(client string, now time.Time) int {
	n, _, _ := t.sess.callbacks.read(client, now)
	return n
}

// start registers a session, unless another client or account got the
// same cookie: then it is none.
func (s *sessions) start(id string, ss *session, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if until, ok := s.shared[id]; ok {
		if now.Before(until) {
			s.shared[id] = now.Add(s.ttl) // still handed out: still none
			return
		}
		delete(s.shared, id)
	}
	if old := s.find(id, now); old != nil && (old.client != ss.client || old.account != ss.account) {
		s.share(id, now)
		return
	}
	s.put(id, ss, now)
	if names := *s.names.Load(); !names[ss.name] && len(names) < maxSessionNames {
		next := make(map[string]bool, len(names)+1)
		for n := range names {
			next[n] = true
		}
		next[ss.name] = true
		s.names.Store(&next)
	}
}

// share marks a pseudonym as no session. Called with mu held.
func (s *sessions) share(id string, now time.Time) {
	delete(s.m, id)
	if len(s.shared) >= maxShared {
		for k := range s.shared {
			delete(s.shared, k)
			break
		}
	}
	s.shared[id] = now.Add(s.ttl)
}

// put stores a session. A full table drops one that ended, else one
// without an account (a callback's, which anyone can start), else any.
// Called with mu held.
func (s *sessions) put(id string, ss *session, now time.Time) {
	if _, ok := s.m[id]; !ok && len(s.m) >= maxSessions {
		victim, n := "", 0
		for k, old := range s.m {
			if s.over(old, now) {
				victim = k
				break
			}
			if victim == "" || old.account == "" && s.m[victim].account != "" {
				victim = k
			}
			if n++; n == 64 {
				break
			}
		}
		delete(s.m, victim)
	}
	s.m[id] = ss
}

func (s *sessions) over(ss *session, now time.Time) bool {
	return now.Sub(ss.start) >= s.ttl || !ss.until.IsZero() && now.After(ss.until)
}

// find returns the session a pseudonym names, if it has not ended.
// Called with mu held.
func (s *sessions) find(id string, now time.Time) *session {
	ss := s.m[id]
	if ss != nil && s.over(ss, now) {
		delete(s.m, id)
		return nil
	}
	return ss
}

// carried notes who carried a session, and says whether so many did that
// its cookie is one many clients get. Called with mu held.
func (s *sessions) carried(id string, ss *session, client string, dev Device, now time.Time) (shared bool) {
	note := func(list []uint64, v uint64, most int) ([]uint64, bool) {
		if v == 0 || slices.Contains(list, v) {
			return list, false
		}
		list = append(list, v)
		return list, len(list) > most
	}
	var many, manyUAs bool
	ss.clients, many = note(ss.clients, fingerprint(client), maxSessionClients)
	ss.uas, manyUAs = note(ss.uas, fingerprint(dev.UA), maxSessionUAs)
	if many || manyUAs {
		s.share(id, now)
		return true
	}
	return false
}

// Session finds the session a request's cookies carry, counts its use by
// the client and the swarm, and returns what the rules see of it. cookies
// is the Cookie header, its lines joined with "; ". The swarm is this
// request's; the share of failed logins is that of the swarm that logged
// in, as a login's POST makes a swarm of its own. Of several sessions, the
// one this client started counts.
func (t *Tracker) Session(cookies, client, swarm string, dev Device, now time.Time) engine.SessionInfo {
	if !t.SessionsOn() || cookies == "" {
		return engine.SessionInfo{}
	}
	s := t.sess
	names := *s.names.Load()
	if len(names) == 0 {
		return engine.SessionInfo{}
	}
	// Hashed before the lock: a request can't hold up the others with a
	// header full of cookies.
	var ids []string
	for _, part := range strings.Split(cookies, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		if !names[name] || !sessionLike(value) {
			continue
		}
		if ids = append(ids, t.sessionID(name, value)); len(ids) == maxCandidates {
			break
		}
	}
	if len(ids) == 0 {
		return engine.SessionInfo{}
	}
	var id string
	var ss session
	var changed bool
	s.mu.Lock()
	var found *session
	for _, pid := range ids {
		if c := s.find(pid, now); c != nil && (found == nil || c.client == client && found.client != client) {
			id, found = pid, c
		}
	}
	if found != nil && !s.carried(id, found, client, dev, now) {
		changed = found.dev.see(dev)
		ss = *found
	} else {
		id = ""
	}
	s.mu.Unlock()
	if id == "" {
		return engine.SessionInfo{}
	}
	info := engine.SessionInfo{ID: id, Via: ss.via, Age: int(now.Sub(ss.start) / time.Second),
		DeviceChanged: changed, ClientChanged: ss.client != client, LoginUnusual: slices.Clone(ss.unusual)}
	t.useSession(&ss, client, swarm, now)
	_, _, info.ClientAccounts = s.clients.read(client, now)
	_, _, info.SwarmAccounts = s.swarms.read(swarm, now)
	info.LoginFailurePercent = t.swarmFailurePercent(ss.swarm, now)
	return info
}

// useSession counts a session's use by a client and a swarm: its account,
// or, without one, the session as it started, however often it moved.
func (t *Tracker) useSession(ss *session, client, swarm string, now time.Time) {
	who := cmp.Or(ss.account, ss.origin)
	t.sess.clients.add(client, who, now, false)
	t.sess.swarms.add(swarm, who, now, false)
}

// swarmFailurePercent is the share of a swarm's logins that failed, over
// the long window when there is one.
func (t *Tracker) swarmFailurePercent(swarm string, now time.Time) int {
	attempts, failures, _ := t.swarmsLong.read(swarm, now)
	if t.long == 0 {
		attempts, failures, _ = t.swarms.read(swarm, now)
	}
	if attempts <= 0 {
		return 0
	}
	return min(failures*100/attempts, 100)
}

// RotateSession follows a session to the new cookie an answer sets for it,
// and ends it when the answer only deletes its cookie: the same name, path
// and domain, as a browser tells one cookie from another. It returns the
// new pseudonyms, and whether the session ended.
func (t *Tracker) RotateSession(id string, setCookies []string, now time.Time) (moved []string, ended bool) {
	if !t.SessionsOn() || id == "" {
		return nil, false
	}
	s := t.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.find(id, now)
	if ss == nil {
		return nil, false
	}
	gone := false
	var to []*http.Cookie
	for _, sc := range setCookies[:min(len(setCookies), maxSetCookies)] {
		c, err := http.ParseSetCookie(sc)
		if err != nil || c.Name != ss.name || !ss.same(c) {
			continue
		}
		if deleted(c, now) {
			gone = true
			continue
		}
		if nid := t.sessionID(c.Name, c.Value); sessionLike(c.Value) && nid != id && !slices.Contains(moved, nid) && len(moved) < maxStarted {
			moved, to = append(moved, nid), append(to, c)
		}
	}
	switch {
	case len(moved) > 0:
		s.move(id, ss, moved, to, now)
		return moved, false
	case gone:
		delete(s.m, id) // logged out
		return nil, true
	}
	return nil, false
}

// same says whether a Set-Cookie is for the session's cookie: its path and
// domain, where both name them. One without a Path takes the request's
// directory, which tempeh doesn't keep, and a session taken over from
// another worker's log knows neither.
func (ss *session) same(c *http.Cookie) bool {
	return (c.Path == "" || ss.path == "" || c.Path == ss.path) &&
		(c.Domain == "" || ss.domain == "" || strings.EqualFold(c.Domain, ss.domain))
}

// move puts the session under its new pseudonyms, with the path and the
// domain of the cookies that set them (to: nil when taken over from a log),
// and lets the old one go after retireAfter. Called with mu held.
func (s *sessions) move(id string, ss *session, moved []string, to []*http.Cookie, now time.Time) {
	for i, nid := range moved[:min(len(moved), maxStarted)] {
		cp := *ss
		cp.until = time.Time{}
		cp.uas, cp.clients = slices.Clone(ss.uas), slices.Clone(ss.clients)
		if i < len(to) {
			cp.path, cp.domain = to[i].Path, strings.ToLower(to[i].Domain)
		}
		s.put(nid, &cp, now)
	}
	if ss.until.IsZero() {
		ss.until = now.Add(retireAfter)
	}
}

// SeenSession counts what another worker's event, or one restored from
// the log, says of sessions: the ones its answer started (account the
// login's pseudonym), the ones a session moved to or that ended, and the
// use of one.
func (t *Tracker) SeenSession(info engine.SessionInfo, account, client, swarm string, dev Device, at time.Time) {
	if !t.SessionsOn() {
		return
	}
	now := time.Now()
	if at.After(now) {
		at = now
	}
	if now.Sub(at) >= t.sess.ttl {
		return
	}
	s := t.sess
	if info.StartedVia == ViaLogin || info.StartedVia == ViaCallback {
		if info.StartedVia == ViaCallback {
			account = ""
		}
		for _, st := range info.Started[:min(len(info.Started), maxStarted)] {
			name, id, ok := strings.Cut(st, "=")
			if !ok || name == "" || len(name) > maxCookieName || len(id) != 16 {
				continue
			}
			s.start(id, newSession(name, "", "", id, account, client, swarm, dev, info.StartedVia, at), at)
		}
	}
	if info.ID == "" {
		return
	}
	s.mu.Lock()
	ss := s.find(info.ID, now)
	var cp session
	used := ss != nil && !s.carried(info.ID, ss, client, dev, at)
	if used {
		ss.dev.see(dev) // what it had not seen of the device yet, as there
		cp = *ss
		var moved []string
		for _, nid := range info.Moved {
			if len(nid) == 16 {
				moved = append(moved, nid)
			}
		}
		switch {
		case len(moved) > 0:
			s.move(info.ID, ss, moved, nil, at)
		case info.Ended:
			delete(s.m, info.ID)
		}
	}
	s.mu.Unlock()
	if used {
		t.useSession(&cp, client, swarm, at)
	}
}
