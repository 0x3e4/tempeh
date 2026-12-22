package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"html"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/oidc"
	"github.com/0x3e4/tempeh/internal/state"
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

// roleFor is the highest role whose list names one of names (see named).
// Without any roles, a login proxy lets in admins (what
// dashboard.actions always meant) and OIDC viewers: everyone the provider
// knows must not be able to turn tempeh off.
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
				if roleNames(l, n) {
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

// grantedBy says which of a person's names gave them role, as the page
// shows it ("group:tempeh-admins"): "default" when no list decided it (no
// roles at all, or a viewer while no viewer list is set), "" for none.
// Only their own names: never an entry of the roles.
func grantedBy(roles config.Roles, role Role, names []string) string {
	var list []string
	switch role {
	case RoleAdmin:
		list = roles.Admin
	case RoleOperator:
		list = roles.Operator
	case RoleViewer:
		list = roles.Viewer
	default:
		return ""
	}
	if roles.Empty() || role == RoleViewer && len(list) == 0 {
		return "default"
	}
	for _, n := range names {
		for _, l := range list {
			if roleNames(l, n) {
				return n
			}
		}
	}
	return ""
}

// named is a person's name with its kind, as roles read it: user:, sub:,
// email: or group:, then the name the provider or the login proxy gave.
// tempeh writes the kind, so a name the person picked never chooses it.
// A session or MCP grant made before kinds holds its names bare; asHeld
// reads them as any:, which only an entry without a kind names.
func named(kind, name string) string { return kind + ":" + name }

// asHeld are the names a session or MCP grant holds: with their kind
// since kinds (typed), bare before.
func asHeld(names []string, typed bool) []string {
	if typed {
		return names
	}
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = named("any", n)
	}
	return out
}

// grantNames are the names an MCP grant holds, as roles read them.
func grantNames(g state.MCPGrant) []string { return asHeld(g.Names, g.Typed) }

// roleNames reports whether the dashboard.roles entry names the person's
// name (see named). An entry with a kind names only a name of that kind;
// one without names any kind, as before kinds. Compared without case,
// ASCII letters only: Unicode's folding would let U+017F stand for s. A
// subject is compared exactly, as the provider gives it.
func roleNames(entry, name string) bool {
	ek, ev := config.RoleEntry(entry)
	nk, nv, ok := strings.Cut(name, ":")
	if !ok { // never written so; read as from before kinds
		nk, nv = "any", name
	}
	switch {
	case ek == "":
		return asciiFold(ev, nv)
	case ek != nk:
		return false
	case ek == "sub":
		return ev == nv
	}
	return asciiFold(ev, nv)
}

// asciiFold is strings.EqualFold for ASCII letters only.
func asciiFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// who is the person a dashboard request comes from.
type who struct {
	user    string
	role    Role
	auth    string   // "oidc" or "proxy": how role was read
	unnamed bool     // the login proxy gave no name: user is dashboard.default_user
	names   []string // what roles may name them by: an MCP grant keeps them, to read the role again on every call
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
		if d.Auth == "oidc" || !proven(r, d.ProxyProof) {
			return who{auth: "proxy"}, true // no name and no role: nothing it says counts
		}
		p.user = dashboardUser(r, d.UserHeader, d.DefaultUser)
		var names []string
		if d.UserHeader != "" && strings.TrimSpace(r.Header.Get(d.UserHeader)) != "" {
			names = append(names, named("user", p.user))
		} else {
			p.unnamed = true
		}
		if d.GroupsHeader != "" {
			for _, g := range splitGroups(r.Header.Values(d.GroupsHeader)) {
				names = append(names, named("group", g))
			}
		}
		p.auth, p.names = "proxy", namedOnly(d.Roles, names)
		p.role = roleFor(d.Roles, "proxy", names)
		return p, true
	}
	var s session
	c, err := r.Cookie(sessionCookie)
	if err != nil || !a.Auth.open("session", c.Value, &s) || a.Auth.now().Unix() > s.Exp {
		return who{}, false
	}
	names := asHeld(s.Names, s.Typed)
	return who{user: s.User, role: roleFor(d.Roles, "oidc", names), auth: "oidc", names: names}, true
}

// proven reports whether a request carries the login proxy's secret, once
// and alone, where dashboard.proxy_proof asks for one.
func proven(r *http.Request, p config.DashboardProof) bool {
	if p.SecretFile == "" {
		return true
	}
	vs := r.Header.Values(p.Header)
	if len(vs) != 1 {
		return false
	}
	ok := 0
	for _, s := range p.Secrets {
		ok |= subtle.ConstantTimeCompare([]byte(vs[0]), []byte(s))
	}
	return ok == 1
}

// unproven refuses a dashboard request without the login proxy's secret and
// says so on the audit stream, at most once a minute with how many there
// were. Nobody signed in may read the answer, so it says no more than how
// to set it right.
func (a *API) unproven(w http.ResponseWriter, r *http.Request, header string) {
	http.Error(w, "this request did not come through the login proxy: dashboard.proxy_proof asks it for a secret in "+
		http.CanonicalHeaderKey(header), http.StatusForbidden)
	n := a.unprovenN.Add(1)
	now := time.Now().Unix()
	last := a.unprovenAt.Load()
	if now-last < 60 || !a.unprovenAt.CompareAndSwap(last, now) {
		return
	}
	a.unprovenN.Store(0)
	attrs := append([]any{logship.StreamKey, logship.StreamAudit, "action", r.Method + " " + r.URL.Path,
		"status", http.StatusForbidden}, a.remote(r)...)
	a.auditLog().Warn("dashboard: refused, without the login proxy's secret", append(attrs,
		"had_secret", len(r.Header.Values(header)) > 0, "refused_since_last", n)...)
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
	Typed bool     `json:"t,omitempty"` // Names with their kind (named); bare in a session from before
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
	mux.HandleFunc("POST /auth/login", a.signIn) // the name asked first, in the body: no history, no proxy log holds it
	mux.HandleFunc("GET /auth/callback", a.signInDone)
	mux.HandleFunc("POST /auth/logout", a.audited(a.signOut))
	mux.HandleFunc("GET /auth/signed-out", func(w http.ResponseWriter, r *http.Request) {
		a.authPage(w, r, http.StatusOK, en("Signed out"), en("You are signed out of the tempeh dashboard. Your provider still knows you: signing in again may not ask for a password."))
	})
}

// signIn sends the browser to the provider. With dashboard.oidc.ask_name
// it takes the name the sign-in page asked for, posted, and without one
// goes back to that page. Whatever the name, the answer is the same
// redirect: nothing here says whether a role names it.
func (a *API) signIn(w http.ResponseWriter, r *http.Request) {
	hint := ""
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if r.ParseForm() == nil {
			hint = loginHint(r.PostForm.Get("user")) // the body's only, not the URL's
		}
	}
	if hint == "" && a.Config().Dashboard.OIDC.AskName {
		w.Header().Set("Location", "../") // the sign-in page, which asks
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	s := start{Start: oidc.NewStart(), Exp: a.Auth.now().Add(startTTL).Unix()}
	to, err := a.Auth.provider.AuthURL(r.Context(), s.Start, hint)
	if err != nil {
		a.logAuth(r, slog.LevelWarn, "dashboard sign-in: provider unavailable", "err", err.Error())
		a.authPage(w, r, http.StatusBadGateway, en("Sign-in unavailable"), en("tempeh cannot reach the sign-in provider right now. Try again in a moment; the log says why."))
		return
	}
	http.SetCookie(w, a.Auth.cookie(startCookie, a.Auth.seal("start", s), a.Auth.base+"auth/", startTTL))
	if r.Method != http.MethodPost {
		http.Redirect(w, r, to, http.StatusFound)
		return
	}
	// A posted name goes on by a page that moves on, not a redirect: the
	// dashboard's CSP has form-action 'self', and browsers hold a form's
	// redirects to it, so a redirect to the provider would be refused. A
	// refresh is a navigation of its own, which form-action leaves alone.
	host := a.providerHost()
	if u, err := url.Parse(to); err == nil && u.Host != "" {
		host = u.Host
	}
	writeSignIn(w, r, http.StatusOK, signInView{Prefix: "../", Title: en("Signing in"), Text: en("On to {host}."), Vars: []string{"host", host}, Provider: host, Go: to,
		Head: template.HTML(`<meta http-equiv="refresh" content="0; url=` + html.EscapeString(to) + `">` + "\n" + iconLinks("../"))}) // #nosec G203 -- the URL escaped, the rest ours
}

// loginHint is the name someone typed, as the provider gets it: trimmed,
// one line of at most 254 bytes (an email's limit), or "" for none.
func loginHint(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 254 || !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return ""
	}
	return s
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
		a.authPage(w, r, http.StatusForbidden, en("Sign-in refused"), en("The provider did not sign you in: {error}."), "error", clip(q.Get("error"), 100))
		return
	case err != nil || !a.Auth.open("start", c.Value, &s) || a.Auth.now().Unix() > s.Exp:
		a.authPage(w, r, http.StatusBadRequest, en("Sign-in expired"), en("This sign-in was not started here, or took too long. Start it again."))
		return
	case subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(s.State)) != 1 || q.Get("code") == "":
		a.authPage(w, r, http.StatusBadRequest, en("Sign-in mismatch"), en("The answer from the provider does not belong to this sign-in. Start it again."))
		return
	}
	http.SetCookie(w, a.Auth.cookie(startCookie, "", a.Auth.base+"auth/", 0)) // used up
	id, err := a.Auth.provider.Exchange(r.Context(), q.Get("code"), s.Start)
	if err != nil {
		a.logAuth(r, slog.LevelWarn, "dashboard sign-in failed", "err", err.Error())
		a.authPage(w, r, http.StatusBadGateway, en("Sign-in failed"), en("The provider's answer did not check out. The log says why."))
		return
	}
	d := &a.Config().Dashboard
	// The names a role can be given by; of the groups, those a role names
	// now, so the cookie stays small whatever the provider lists.
	// The user claim is a user's name whatever it holds (an address too):
	// only a verified email is one (oidc's identity).
	names := []string{named("user", id.User), named("sub", id.Subject)}
	if id.Email != "" {
		names = append(names, named("email", id.Email))
	}
	all := config.Roles{Viewer: append(append(append([]string{}, d.Roles.Admin...), d.Roles.Operator...), d.Roles.Viewer...)}
	for _, g := range id.Groups {
		if g := named("group", g); len(names) < maxNames && !all.Empty() && roleFor(all, "oidc", []string{g}) == RoleViewer {
			names = append(names, g)
		}
	}
	user := clip(id.User, 100)
	role := roleFor(d.Roles, "oidc", names)
	if role == RoleNone {
		a.logAuth(r, slog.LevelWarn, "dashboard sign-in: no role", "user", user)
		a.authPage(w, r, http.StatusForbidden, en("No access"), en("You are signed in as {user}, but no role in dashboard.roles names you or one of your groups."), "user", user)
		return
	}
	sess := session{User: user, Names: names, Typed: true, Exp: a.Auth.now().Add(a.Auth.session).Unix()}
	http.SetCookie(w, a.Auth.cookie(sessionCookie, a.Auth.seal("session", sess), a.Auth.base, a.Auth.session))
	a.logAuth(r, slog.LevelInfo, "dashboard sign-in", "user", user, "role", role.String())
	// An MCP client's sign-in that waited for this one goes on.
	if c, err := r.Cookie(mcpNextCookie); err == nil && a.MCP != nil {
		http.SetCookie(w, a.Auth.cookie(mcpNextCookie, "", a.Auth.base, 0))
		if q, ok := a.MCP.Request(c.Value); ok {
			w.Header().Set("Location", "../oauth/authorize?"+q)
			w.WriteHeader(http.StatusSeeOther)
			return
		}
	}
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
	attrs := append(append([]any{logship.StreamKey, logship.StreamAudit}, a.remote(r)...), kv...)
	log.Log(r.Context(), level, msg, attrs...)
}

// signInView is what a page of the sign-in shows: the brand, a heading, a
// line and the way in, which names the provider it sends people to. Tab,
// Title, Text and Error are English texts (en), shown in L, their {name}s
// filled from Vars.
type signInView struct {
	L        lang          // the language shown
	Prefix   string        // from the page's path back to the dashboard's own: "", "../"
	Tab      string        // the window's title; "" is Title
	Title    string        // the heading
	Text     string        // the line under it
	Vars     []string      // the {name}s of Tab, Title and Text: name, value, ...
	Error    string        // what went wrong, in a word or two ("not signed in"); "" when nothing did
	Provider string        // the provider's host; "" names none
	Ask      bool          // ask for the email or user name first (dashboard.oidc.ask_name)
	Go       string        // where the page moves on to (the provider, after the name); "" stays
	Back     bool          // signed in already: a way back to the dashboard, no way in
	Head     template.HTML // more for <head>, made here: icons, the landing page's redirect and preview tags
}

// T is key in the page's language, its {name}s filled from Vars.
func (v signInView) T(key string) string { return v.L.Tr(key, v.Vars...) }

var signInTemplate = template.Must(template.New("sign-in").Parse(`<!doctype html>
<html lang="{{.L.Tag}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{if .Tab}}{{.T .Tab}}{{else}}{{.T .Title}}{{end}} - Tempeh</title>
{{.Head}}
<link rel="stylesheet" href="{{.Prefix}}tokens.css?v={{.V}}">
<link rel="stylesheet" href="{{.Prefix}}base.css?v={{.V}}">
<link rel="stylesheet" href="{{.Prefix}}app.css?v={{.V}}">
<script type="module" src="{{.Prefix}}signin.js?v={{.V}}"></script>
</head>
<body class="auth-body" data-caption="{{.L.Tr "An illustration, not live traffic."}}">
<main class="auth{{if .Error}} auth--error{{end}}">
<div class="auth__panel">
<p class="auth__brand"><img src="{{.Prefix}}logo.svg" width="40" height="40" alt=""><span>Tempeh</span></p>
{{if .Error}}<p class="auth__state"><span class="mark mark--bad"><span class="dot" aria-hidden="true"></span><span>{{.L.Tr .Error}}</span></span></p>
{{end}}<h1 class="auth__title">{{.T .Title}}</h1>
<p class="auth__text">{{.T .Text}}</p>
{{if .Go}}<a class="btn btn--primary auth__go" href="{{.Go}}"><span class="auth__go-text">{{.L.Tr "Continue to {provider}" "provider" .Provider}}</span></a>
{{else if .Back}}<a class="btn auth__go" href="{{.Prefix}}"><span class="auth__go-text">{{.L.Tr "Open the dashboard"}}</span></a>
{{else if .Ask}}<form class="auth__form" method="post" action="{{.Prefix}}auth/login">
<label class="field__label" for="user">{{.L.Tr "Email or user name"}}</label>
<input class="input auth__input" id="user" name="user" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="254" required{{if not .Error}} autofocus{{end}}>
<button class="btn btn--primary auth__go" type="submit">{{.L.Tr "Continue"}}</button>
</form>
{{if .Provider}}<p class="auth__note">{{.L.Tr "{provider} asks for your password next. tempeh keeps none." "provider" .Provider}}</p>
{{end}}{{else}}<a class="btn btn--primary auth__go" href="{{.Prefix}}auth/login"{{if .Provider}} title="{{.L.Tr "Sign in with {provider}" "provider" .Provider}}"{{end}}><span class="auth__go-text">{{if .Provider}}{{.L.Tr "Sign in with {provider}" "provider" .Provider}}{{else}}{{.L.Tr "Sign in"}}{{end}}</span></a>
{{if .Provider}}<p class="auth__note">{{.L.Tr "tempeh sends you to {provider} and back, and keeps no password." "provider" .Provider}}</p>
{{end}}{{end}}</div>
</main>
</body>
</html>
`))

// writeSignIn writes a page of the sign-in in r's language.
// V is the version the sign-in pages ask for the dashboard's files with
// (assets.go).
func (signInView) V() string { return assets.version }

func writeSignIn(w http.ResponseWriter, r *http.Request, code int, v signInView) {
	v.L = langOf(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Add("Vary", "Accept-Language, Cookie")
	w.WriteHeader(code)
	_ = signInTemplate.Execute(w, v)
}

// authPage is a page of the sign-in under /auth/: what happened, and the
// way to sign in again. title and text are English (en), their {name}s
// filled from kv: name, value, ...
func (a *API) authPage(w http.ResponseWriter, r *http.Request, code int, title, text string, kv ...string) {
	a.authPageAt(w, r, code, "../", title, text, kv...)
}

// authPageAt is authPage for a page at prefix from the dashboard's path.
func (a *API) authPageAt(w http.ResponseWriter, r *http.Request, code int, prefix, title, text string, kv ...string) {
	outcome := ""
	switch {
	case code == http.StatusForbidden && title == "No access":
		outcome = en("signed in, no role")
	case code >= 400:
		outcome = en("not signed in")
	}
	writeSignIn(w, r, code, signInView{Prefix: prefix, Title: title, Text: text, Vars: kv, Error: outcome,
		Provider: a.providerHost(), Ask: a.askName(), Head: template.HTML(iconLinks(prefix))}) // #nosec G203 -- made here; prefix is "../" repeated
}

// signedInPage tells someone signed in what went wrong: no way to sign in
// again, which would only lead to the dashboard and lose what they came for.
func signedInPage(w http.ResponseWriter, r *http.Request, code int, prefix, outcome, title, text string, kv ...string) {
	writeSignIn(w, r, code, signInView{Prefix: prefix, Title: title, Text: text, Vars: kv, Error: outcome, Back: true,
		Head: template.HTML(iconLinks(prefix))}) // #nosec G203 -- made here; prefix is "../" repeated
}

// askName reports whether the sign-in asks for a name before the provider.
func (a *API) askName() bool {
	return a.Auth != nil && a.Config().Dashboard.OIDC.AskName
}

// providerHost names the sign-in provider's host; "" behind a login proxy.
func (a *API) providerHost() string {
	if a.Auth == nil || a.Auth.provider == nil {
		return ""
	}
	return a.Auth.provider.Host()
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) { // not in the middle of a character
			n--
		}
		s = s[:n]
	}
	return s
}

// namedOnly keeps of names the user's own (the first) and those a role
// names now, at most maxNames: what an MCP grant keeps of a login proxy's
// groups header, however long the proxy's list.
func namedOnly(roles config.Roles, names []string) []string {
	if len(names) == 0 {
		return nil
	}
	all := config.Roles{Viewer: append(append(append([]string{}, roles.Admin...), roles.Operator...), roles.Viewer...)}
	out := []string{names[0]}
	for _, n := range names[1:] {
		if len(out) < maxNames && !all.Empty() && roleFor(all, "proxy", []string{n}) == RoleViewer {
			out = append(out, n)
		}
	}
	return out
}

// owner names the person stably, for whose MCP grants are whose: the
// provider's subject with OIDC (a user name or email may be edited at the
// provider; the subject is not), the login proxy's user otherwise.
func (p who) owner() string {
	if p.auth == "oidc" && len(p.names) > 1 {
		if kind, sub, _ := strings.Cut(p.names[1], ":"); kind == "sub" || kind == "any" { // any: as held from before kinds
			return "sub:" + sub
		}
	}
	return "user:" + strings.ToLower(p.user)
}
