package edge

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/login"
)

// noteSession finds the session a login started that the request carries,
// before the rules decide: session.* (internal/login).
func (s *Server) noteSession(r *http.Request, rc *reqCtx) {
	if !s.Logins.SessionsOn() {
		return
	}
	cookies := r.Header.Values("Cookie") // HTTP/2 and HTTP/3 send a line per cookie
	if len(cookies) == 0 {
		return
	}
	req := rc.req
	key := s.loginKey(req.ClientIP)
	req.Session = s.Logins.Session(strings.Join(cookies, "; "), key, req.Swarm.ID, DeviceOf(req), time.Now())
	if s.Privacy != nil && req.Session.ID != "" {
		req.Session.Client = key // what the other workers count it under, from the event log
	}
}

// DeviceOf is what a session compares of the device a request comes from:
// its User-Agent and its TLS fingerprint. A recorded request has both.
func DeviceOf(req *engine.Request) login.Device {
	return login.Device{UA: req.Header("user-agent"), JA4: req.TLS.JA4}
}

// noteSessionAnswer keeps the cookies the upstream's answer sets, where
// they may start a session (a login, a session path) or move one.
func (s *Server) noteSessionAnswer(resp *http.Response, rc *reqCtx) {
	if !s.Logins.SessionsOn() || rc.login == nil && !rc.sessionPath && rc.req.Session.ID == "" {
		return
	}
	if sc := resp.Header["Set-Cookie"]; len(sc) > 0 {
		rc.setCookies = slices.Clone(sc)
	}
}

// SessionAccount is the account a good login's sessions are credited to:
// its one account, as LearnLogin learns it. A login that names several, or
// hides which one the app takes, starts sessions of no account, each
// counting as itself: else the first of names its client chose would get
// them all, and the counts of accounts per client and swarm would stop.
func SessionAccount(l *engine.LoginInfo) string {
	if len(l.Accounts) > 1 || l.AccountAmbiguous {
		return ""
	}
	return l.Account
}

// noteSessionResult starts the sessions a good login's answer, or a
// session path's, set the cookies of, and follows the carried session to
// a cookie set anew. The upstream answered.
func (s *Server) noteSessionResult(rc *reqCtx) {
	// A response withheld (limits.session_cookies) never set its cookies.
	if !s.Logins.SessionsOn() || len(rc.setCookies) == 0 || rc.withheld != "" {
		return
	}
	req := rc.req
	key := s.loginKey(req.ClientIP)
	now := time.Now()
	switch {
	case rc.login != nil && req.Login.Attempt && rc.loginAnswer && !req.Login.Failed:
		req.Session.Started = s.Logins.StartSessions(rc.setCookies, SessionAccount(&req.Login), key, req.Swarm.ID, DeviceOf(req), login.ViaLogin, now)
		req.Session.StartedVia = login.ViaLogin
		s.Logins.MarkSessions(req.Session.Started, req.Login.Unusual) // its requests say the login was unusual
	case rc.sessionPath && req.Status < 400:
		req.Session.Started = s.Logins.StartSessions(rc.setCookies, "", key, req.Swarm.ID, DeviceOf(req), login.ViaCallback, now)
		req.Session.StartedVia = login.ViaCallback
	}
	if len(req.Session.Started) == 0 {
		req.Session.StartedVia = ""
		// A session the answer started is the login's, maybe another
		// account's: the carried one doesn't move onto its cookie.
		req.Session.Moved, req.Session.Ended = s.Logins.RotateSession(req.Session.ID, rc.setCookies, now)
	}
	if s.Privacy != nil && (len(req.Session.Started) > 0 || len(req.Session.Moved) > 0 || req.Session.Ended) {
		req.Session.Client = key
	}
}
