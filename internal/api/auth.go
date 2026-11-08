package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/oidc"
)

// Role is what someone may do on the dashboard. Each includes the ones
// below it.
type Role int

const (
	RoleNone     Role = iota // may not open the dashboard
	RoleViewer               // reads
	RoleOperator             // bans, bypasses, rule modes, shared links
	RoleAdmin                // rules, Sigma, hosts, routes, bot rules, reloads
)

func (r Role) String() string {
	return [...]string{"none", "viewer", "operator", "admin"}[r]
}

// roleFor is the highest role whose list names one of names (groups, user
// name, email address), compared without case. Without any roles, a login
// proxy lets in admins (what dashboard.actions always meant) and OIDC
// viewers: everyone the provider knows must not be able to turn tempeh off.
func roleFor(roles config.Roles, auth string, names []string) Role {
	if roles.Empty() {
		if auth == "oidc" {
			return RoleViewer
		}
		return RoleAdmin
	}
	in := func(list []string) bool {
		for _, n := range names {
			for _, l := range list {
				if strings.EqualFold(strings.TrimSpace(l), n) {
					return true
				}
			}
		}
		return false
	}
	switch {
	case in(roles.Admin):
		return RoleAdmin
	case in(roles.Operator):
		return RoleOperator
	case len(roles.Viewer) == 0 || in(roles.Viewer):
		return RoleViewer
	}
	return RoleNone
}

// who is the person a dashboard request comes from.
type who struct {
	user string
	role Role
}

type whoKey struct{}

func whoFrom(r *http.Request) who {
	w, _ := r.Context().Value(whoKey{}).(who)
	return w
}

// identify says who sent a dashboard request. Behind a login proxy that
// is what its headers say; with OIDC, the session cookie. signedIn is
// false for OIDC without a valid session.
func (a *API) identify(r *http.Request) (p who, signedIn bool) {
	d := &a.Config().Dashboard
	if a.Auth == nil {
		p.user = dashboardUser(r, d.UserHeader, d.DefaultUser)
		var names []string
		if d.UserHeader != "" && strings.TrimSpace(r.Header.Get(d.UserHeader)) != "" {
			names = append(names, p.user)
		}
		if d.GroupsHeader != "" {
			names = append(names, splitGroups(r.Header.Values(d.GroupsHeader))...)
		}
		p.role = roleFor(d.Roles, "proxy", names)
		return p, true
	}
	var s session
	c, err := r.Cookie(sessionCookie)
	if err != nil || !a.Auth.open("session", c.Value, &s) || a.Auth.now().Unix() > s.Exp {
		return who{}, false
	}
	return who{user: s.User, role: roleFor(d.Roles, "oidc", s.Names)}, true
}

// splitGroups reads a proxy's groups header: Authentik separates them
// with "|", oauth2-proxy and Authelia with ",".
func splitGroups(values []string) []string {
	var out []string
	for _, v := range values {
		for _, g := range strings.FieldsFunc(v, func(r rune) bool { return r == '|' || r == ',' }) {
			if g = strings.TrimSpace(g); g != "" && len(out) < 256 {
				out = append(out, g)
			}
		}
	}
	return out
}

// DashboardAuth signs people in to the dashboard with OpenID Connect
// (dashboard.auth: oidc). A sign-in is a signed cookie: every worker that
// shares the key accepts it, and nothing is stored.
type DashboardAuth struct {
	provider *oidc.Provider
	session  time.Duration
	secure   bool   // the cookies are Secure (the redirect URL is https)
	base     string // the dashboard's path at the redirect URL's host: "/", "/tempeh/"
	origin   string // the redirect URL's scheme and host, for link previews
	key      atomic.Pointer[[]byte]
	now      func() time.Time
}

// NewDashboardAuth returns the sign-in for an OIDC configuration that
// config.Load checked. client may be nil.
func NewDashboardAuth(cfg config.OIDC, client *http.Client) *DashboardAuth {
	u, _ := url.Parse(cfg.RedirectURL)
	d := &DashboardAuth{
		provider: oidc.New(oidc.Config{Issuer: cfg.Issuer, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret,
			RedirectURL: cfg.RedirectURL, Scopes: cfg.Scopes, UserClaim: cfg.UserClaim, GroupsClaim: cfg.GroupsClaim}, client),
		session: cfg.Session,
		secure:  u.Scheme == "https",
		base:    strings.TrimSuffix(u.Path, "auth/callback"),
		origin:  u.Scheme + "://" + u.Host,
		now:     time.Now,
	}
	return d
}

// SetKey sets the key sign-ins are signed with. Workers must share it, or
// a sign-in on one is worthless on the others.
func (d *DashboardAuth) SetKey(key []byte) {
	k := append([]byte(nil), key...)
	d.key.Store(&k)
}

const (
	sessionCookie = "tempeh_dashboard"
	startCookie   = "tempeh_signin"
	startTTL      = 10 * time.Minute
	maxNames      = 32
)

// session is a sign-in: who, the names their role is looked up by (the
// user, email, subject and the groups any role named when they signed
// in), and until when.
type session struct {
	User  string   `json:"u"`
	Names []string `json:"n"`
	Exp   int64    `json:"e"`
}

// start is a sign-in on its way through the provider.
type start struct {
	oidc.Start
	Exp int64 `json:"e"`
}

func (d *DashboardAuth) mac(label string, payload []byte) []byte {
	k := d.key.Load()
	if k == nil {
		return nil
	}
	m := hmac.New(sha256.New, *k)
	m.Write([]byte(label))
	m.Write([]byte{0})
	m.Write(payload)
	return m.Sum(nil)
}

func (d *DashboardAuth) seal(label string, v any) string {
	payload, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(d.mac(label, payload))
}

func (d *DashboardAuth) open(label, s string, v any) bool {
	p, m, ok := strings.Cut(s, ".")
	if !ok || len(s) > 8<<10 {
		return false
	}
	payload, err1 := base64.RawURLEncoding.DecodeString(p)
	sum, err2 := base64.RawURLEncoding.DecodeString(m)
	want := d.mac(label, payload)
	if err1 != nil || err2 != nil || want == nil || !hmac.Equal(sum, want) {
		return false
	}
	return json.Unmarshal(payload, v) == nil
}

func (d *DashboardAuth) cookie(name, value, path string, maxAge time.Duration) *http.Cookie {
	c := &http.Cookie{Name: name, Value: value, Path: path, HttpOnly: true, Secure: d.secure,
		SameSite: http.SameSiteLaxMode} // Lax: the provider sends the browser back with a cross-site GET
	if maxAge > 0 {
		c.MaxAge = int(maxAge.Seconds())
	} else {
		c.MaxAge = -1
	}
	return c
}

// authRoutes adds the sign-in to the dashboard's mux.
func (a *API) authRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", a.signIn)
	mux.HandleFunc("GET /auth/callback", a.signInDone)
	mux.HandleFunc("POST /auth/logout", a.audited(a.signOut))
	mux.HandleFunc("GET /auth/signed-out", func(w http.ResponseWriter, r *http.Request) {
		authPage(w, http.StatusOK, "Signed out", "You are signed out of the tempeh dashboard. Your provider still knows you: signing in again may not ask for a password.")
	})
}

// signIn sends the browser to the provider.
func (a *API) signIn(w http.ResponseWriter, r *http.Request) {
	s := start{Start: oidc.NewStart(), Exp: a.Auth.now().Add(startTTL).Unix()}
	to, err := a.Auth.provider.AuthURL(r.Context(), s.Start)
	if err != nil {
		a.logAuth(r, slog.LevelWarn, "dashboard sign-in: provider unavailable", "err", err.Error())
		authPage(w, http.StatusBadGateway, "Sign-in unavailable", "tempeh cannot reach the sign-in provider right now. Try again in a moment; the log says why.")
		return
	}
	http.SetCookie(w, a.Auth.cookie(startCookie, a.Auth.seal("start", s), a.Auth.base+"auth/", startTTL))
	http.Redirect(w, r, to, http.StatusFound)
}

// signInDone takes the provider's answer: the code, for the browser that
// started this sign-in.
func (a *API) signInDone(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var s start
	c, err := r.Cookie(startCookie)
	switch {
	case q.Get("error") != "":
		a.logAuth(r, slog.LevelWarn, "dashboard sign-in refused by the provider", "error", clip(q.Get("error"), 100), "description", clip(q.Get("error_description"), 200))
		authPage(w, http.StatusForbidden, "Sign-in refused", "The provider did not sign you in: "+clip(q.Get("error"), 100)+".")
		return
	case err != nil || !a.Auth.open("start", c.Value, &s) || a.Auth.now().Unix() > s.Exp:
		authPage(w, http.StatusBadRequest, "Sign-in expired", "This sign-in was not started here, or took too long. Start it again.")
		return
	case subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(s.State)) != 1 || q.Get("code") == "":
		authPage(w, http.StatusBadRequest, "Sign-in mismatch", "The answer from the provider does not belong to this sign-in. Start it again.")
		return
	}
	http.SetCookie(w, a.Auth.cookie(startCookie, "", a.Auth.base+"auth/", 0)) // used up
	id, err := a.Auth.provider.Exchange(r.Context(), q.Get("code"), s.Start)
	if err != nil {
		a.logAuth(r, slog.LevelWarn, "dashboard sign-in failed", "err", err.Error())
		authPage(w, http.StatusBadGateway, "Sign-in failed", "The provider's answer did not check out. The log says why.")
		return
	}
	d := &a.Config().Dashboard
	// The names a role can be given by; of the groups, those a role names
	// now, so the cookie stays small whatever the provider lists.
	names := []string{id.User, id.Subject}
	if id.Email != "" {
		names = append(names, id.Email)
	}
	named := config.Roles{Viewer: append(append(append([]string{}, d.Roles.Admin...), d.Roles.Operator...), d.Roles.Viewer...)}
	for _, g := range id.Groups {
		if len(names) < maxNames && !named.Empty() && roleFor(named, "oidc", []string{g}) == RoleViewer {
			names = append(names, g)
		}
	}
	user := clip(id.User, 100)
	role := roleFor(d.Roles, "oidc", names)
	if role == RoleNone {
		a.logAuth(r, slog.LevelWarn, "dashboard sign-in: no role", "user", user)
		authPage(w, http.StatusForbidden, "No access", "You are signed in as "+user+", but no role in dashboard.roles names you or one of your groups.")
		return
	}
	sess := session{User: user, Names: names, Exp: a.Auth.now().Add(a.Auth.session).Unix()}
	http.SetCookie(w, a.Auth.cookie(sessionCookie, a.Auth.seal("session", sess), a.Auth.base, a.Auth.session))
	a.logAuth(r, slog.LevelInfo, "dashboard sign-in", "user", user, "role", role.String())
	// Back to the dashboard: relative, so a path in front of it stays.
	w.Header().Set("Location", "../")
	w.WriteHeader(http.StatusSeeOther)
}

// signOut ends the sign-in here. The provider's own session stays: ending
// it would sign the person out of every other application too.
func (a *API) signOut(w http.ResponseWriter, r *http.Request) {
	if !actionAsked(r) || !sameOrigin(r, a.Config().Dashboard.Hosts) {
		writeErr(w, http.StatusForbidden, "not from a page of this dashboard")
		return
	}
	if p, ok := a.identify(r); ok {
		note(r, "user", p.user)
	}
	http.SetCookie(w, a.Auth.cookie(sessionCookie, "", a.Auth.base, 0))
	w.WriteHeader(http.StatusNoContent)
}

// logAuth writes a sign-in to the audit log.
func (a *API) logAuth(r *http.Request, level slog.Level, msg string, kv ...any) {
	log := a.Log
	if log == nil {
		log = slog.Default()
	}
	attrs := append([]any{logship.StreamKey, logship.StreamAudit, "remote", r.RemoteAddr}, kv...)
	log.Log(r.Context(), level, msg, attrs...)
}

// authPage is a page of the sign-in: a heading, a line and a way back.
func authPage(w http.ResponseWriter, code int, title, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>%[1]s - Tempeh</title>
%[3]s
<link rel="stylesheet" href="../app.css">
</head>
<body>
<main class="container auth-page">
<h1>%[1]s</h1>
<p>%[2]s</p>
<p><a class="btn" href="login">Sign in</a></p>
</main>
</body>
</html>
`, html.EscapeString(title), html.EscapeString(text), iconLinks("../"))
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}
