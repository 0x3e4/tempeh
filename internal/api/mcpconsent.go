package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"html"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/clientmeta"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/state"
)

// The authorization endpoint, on the dashboard: people allow an MCP client
// signed in as they are there, with the role they have there. Nothing goes
// back to a client before its client_id and redirect_uri checked out; only
// then do errors go to the client, with state and iss (RFC 9207).

const (
	maxAuthorizeQuery = 4 << 10
	consentTTL        = 10 * time.Minute
	mcpNextCookie     = "tempeh_mcp_next"
)

// authzRequest is an authorization request that checked out.
type authzRequest struct {
	client     clientmeta.Client
	registered bool // dynamically registered: no URL vouches for it
	redirect   string
	state      string
	challenge  string
	scopes     []string
	operate    bool // the scope to act may be offered: asked for, dashboard.mcp.write, an operator
	propose    bool // the scope to propose may be offered: asked for, dashboard.mcp.propose, an operator
}

// authzFail is why a request did not check out: shown on a page (before
// the client and its redirect checked out), or sent back to the client.
type authzFail struct {
	page     string   // shown (en); the client is not trusted with the answer
	vars     []string // the {name}s of page: name, value, ...
	code     string   // an RFC 6749 error for the client
	desc     string
	redirect string
	state    string
	// trusted: dashboard.mcp.clients lists the client, so its answer may
	// move the browser on by itself (sendBack auto).
	trusted bool
}

func validChallenge(s string) bool { return len(s) == 43 && validVerifier(s) } // S256: 32 bytes, base64url

// checkAuthz checks an authorization request for the person p.
func (a *API) checkAuthz(r *http.Request, p who) (authzRequest, *authzFail) {
	m := a.mcpConf()
	raw := r.URL.RawQuery
	q, err := url.ParseQuery(raw)
	if len(raw) > maxAuthorizeQuery || err != nil {
		return authzRequest{}, &authzFail{page: en("This sign-in request is malformed or longer than 4 KiB.")}
	}
	for _, v := range q {
		if len(v) > 1 {
			return authzRequest{}, &authzFail{page: en("This sign-in request names a parameter twice.")}
		}
	}
	var req authzRequest
	id := q.Get("client_id")
	switch {
	case id == "":
		return req, &authzFail{page: en("This sign-in request names no client (client_id).")}
	case clientmeta.IsURL(id):
		c, err := a.ClientMeta.Get(r.Context(), id, p.user)
		if err != nil {
			return req, &authzFail{page: en("tempeh could not check the client {client}: {error}."), vars: []string{"client", clip(id, 255), "error", err.Error()}}
		}
		req.client = c
	default:
		c, ok := a.MCP.Client(id)
		if !m.Registration || !ok {
			return req, &authzFail{page: en("tempeh does not know the client this sign-in request names. MCP clients name themselves by the address of their metadata document; registration (dashboard.mcp.registration) is off or has forgotten this one.")}
		}
		req.client, req.registered = clientmeta.Client{ID: c.ID, Name: c.Name, Redirects: c.Redirects}, true
	}
	req.redirect = q.Get("redirect_uri")
	if !clientmeta.RedirectAllowed(req.client.Redirects, req.redirect) {
		return req, &authzFail{page: en("The address this sign-in request would send you back to is not one the client lists (redirect_uri). tempeh sends nothing there.")}
	}
	if !clientIn(m.Clients, req.client.ID, req.client.Redirects) {
		return req, &authzFail{page: en("dashboard.mcp.clients does not list this client, so nobody here may allow it.")}
	}
	req.state = q.Get("state")
	back := func(code, desc string) (authzRequest, *authzFail) {
		return req, &authzFail{code: code, desc: desc, redirect: req.redirect, state: req.state, trusted: len(m.Clients) > 0}
	}
	switch {
	case len(req.state) > 512:
		req.state = ""
		return back("invalid_request", "state is longer than 512 bytes")
	case q.Has("request") || q.Has("request_uri"):
		return back("request_not_supported", "request objects are not supported")
	case q.Get("response_type") != "code":
		return back("unsupported_response_type", "response_type must be code")
	case q.Get("code_challenge_method") != "S256" || !validChallenge(q.Get("code_challenge")):
		return back("invalid_request", "PKCE with code_challenge_method S256 is required")
	case q.Has("resource") && !sameResource(q.Get("resource"), m.URL):
		return back("invalid_target", "tempeh issues tokens for its MCP endpoint only")
	case q.Get("prompt") == "none":
		return back("consent_required", "tempeh asks before it allows a client")
	case q.Has("response_mode") && q.Get("response_mode") != "query":
		return back("invalid_request", "response_mode must be query")
	}
	req.challenge = q.Get("code_challenge")
	req.scopes = scopes(q.Get("scope"))
	req.operate = hasScope(strings.Join(req.scopes, " "), scopeOperate) && m.Write && p.role >= RoleOperator
	req.propose = hasScope(strings.Join(req.scopes, " "), scopePropose) && m.Propose && p.role >= RoleOperator
	return req, nil
}

// sendBack takes the browser to the client: with the code, or with an
// error. A page that moves on rather than a redirect: the dashboard's CSP
// has form-action 'self', and browsers hold a form's redirects to it.
// It moves on by itself (auto) only after the person decided, or for a
// client dashboard.mcp.clients lists. Before that, a client whose own
// metadata document or registration is all that vouches for its
// redirect_uri would have the dashboard send its people anywhere (an
// error answered to prompt=none, say): the page names the host and waits
// for a click (RFC 9700 4.11.2).
func (a *API) sendBack(w http.ResponseWriter, r *http.Request, redirect string, params url.Values, name string, auto bool) {
	u, err := url.Parse(redirect)
	if err != nil {
		signedInPage(w, r, http.StatusBadRequest, "../", en("client refused"), en("Sign-in failed"), en("The client's address does not parse."))
		return
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	q.Set("iss", issuer(a.mcpConf()))
	u.RawQuery = q.Encode()
	to := u.String()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !auto {
		writeSignIn(w, r, http.StatusOK, signInView{Prefix: "../", Title: en("Back to {name}"),
			Text: en("This sign-in request cannot be answered here. Continue to {host} only if you started it there."),
			Vars: []string{"name", name, "host", u.Host}, Provider: u.Host, Go: to, Head: template.HTML(iconLinks("../"))}) // #nosec G203 -- ours
		return
	}
	writeSignIn(w, r, http.StatusOK, signInView{Prefix: "../", Title: en("Back to {name}"),
		Text: en("On to {host}."), Vars: []string{"name", name, "host", u.Host}, Provider: u.Host, Go: to,
		Head: template.HTML(`<meta http-equiv="refresh" content="0; url=` + html.EscapeString(to) + `">` + "\n" + iconLinks("../"))}) // #nosec G203 -- the URL escaped, the rest ours
}

func (a *API) authzError(w http.ResponseWriter, r *http.Request, f *authzFail, name string) {
	if f.page != "" {
		signedInPage(w, r, http.StatusBadRequest, "../", en("client refused"), en("Cannot allow this client"), f.page, f.vars...)
		return
	}
	v := url.Values{"error": {f.code}, "error_description": {f.desc}}
	if f.state != "" {
		v.Set("state", f.state)
	}
	a.sendBack(w, r, f.redirect, v, name, f.trusted)
}

// consentToken binds the consent form to the person and to this very
// request, for consentTTL.
func (a *API) consentToken(user, rawQuery string, exp int64) string {
	m := hmac.New(sha256.New, a.MCPKey)
	sum := sha256.Sum256([]byte(rawQuery))
	m.Write([]byte("mcp consent\x00" + user + "\x00" + base64.RawURLEncoding.EncodeToString(sum[:]) + "\x00" + strconv.FormatInt(exp, 10)))
	return strconv.FormatInt(exp, 10) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *API) consentValid(token, user, rawQuery string, now time.Time) bool {
	e, _, ok := strings.Cut(token, ".")
	exp, err := strconv.ParseInt(e, 10, 64)
	if !ok || err != nil || now.Unix() > exp || exp > now.Add(consentTTL).Unix() || len(a.MCPKey) == 0 {
		return false
	}
	return hmac.Equal([]byte(token), []byte(a.consentToken(user, rawQuery, exp)))
}

// oauthAuthorize serves GET and POST /oauth/authorize on the dashboard.
func (a *API) oauthAuthorize(w http.ResponseWriter, r *http.Request, p who, signedIn bool) {
	if a.MCP == nil || !a.mcpConf().Enabled() {
		http.NotFound(w, r)
		return
	}
	d := &a.Config().Dashboard
	if !signedIn {
		// Sign in first, then back here: the request waits on the server,
		// the cookie carries only its id.
		if r.Method != http.MethodGet || len(r.URL.RawQuery) > maxAuthorizeQuery {
			a.authPageAt(w, r, http.StatusBadRequest, "../", en("Sign in first"), en("Start the sign-in from the app again."))
			return
		}
		if !a.mcpLimit.addrs.allow("wait:"+waitKey(a.mcpAddr(r)), tokenPerMinute, time.Minute, time.Now()) {
			a.authPageAt(w, r, http.StatusTooManyRequests, "../", en("Try again shortly"), en("Too many sign-ins from here this minute."))
			return
		}
		id, err := a.MCP.AddRequest(r.URL.RawQuery, a.shown(waitKey(a.mcpAddr(r)))) // a pseudonym under pseudonymize: kept 10 minutes
		if err != nil {
			a.authPageAt(w, r, http.StatusServiceUnavailable, "../", en("Try again shortly"), en("Too many sign-ins are waiting. Start again in a few minutes."))
			return
		}
		http.SetCookie(w, a.Auth.cookie(mcpNextCookie, id, a.Auth.base, state.MCPRequestTTL))
		w.Header().Set("Location", "../")
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	switch {
	case p.role == RoleNone:
		a.authPageAt(w, r, http.StatusForbidden, "../", en("No access"), en("You are signed in as {user}, but no role in dashboard.roles names you or one of your groups."), "user", p.user)
		return
	case d.Auth != "oidc" && strings.TrimSpace(r.Header.Get(d.UserHeader)) == "":
		a.authPageAt(w, r, http.StatusForbidden, "../", en("Who are you?"), en("The login proxy did not say who you are ({header}), so nobody can allow a client for you."), "header", d.UserHeader)
		return
	}
	req, fail := a.checkAuthz(r, p)
	if fail != nil {
		a.authzError(w, r, fail, cmpOr(req.client.Name, "the app"))
		return
	}
	if r.Method == http.MethodGet {
		a.consentPage(w, r, p, req)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "GET or POST", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil || !(fromThisPage(r) || sameOrigin(r, d.Hosts)) || !a.consentValid(r.PostForm.Get("consent"), p.user, r.URL.RawQuery, time.Now()) {
		signedInPage(w, r, http.StatusForbidden, "../", en("expired"), en("Start again"), en("This page was open too long, or did not come from this dashboard. Start the sign-in from the app again."))
		return
	}
	if r.PostForm.Get("decision") != "allow" {
		a.mcpLog(r, slog.LevelInfo, "mcp client refused", logship.StreamKey, logship.StreamAudit, "user", p.user, "client_id", clip(req.client.ID, 255))
		v := url.Values{"error": {"access_denied"}, "error_description": {"the person did not allow it"}}
		if req.state != "" {
			v.Set("state", req.state)
		}
		a.sendBack(w, r, req.redirect, v, req.client.Name, true) // the person decided
		return
	}
	scope := scopeRead
	if req.operate && r.PostForm.Get("operate") == "on" {
		scope += " " + scopeOperate
	}
	if req.propose && r.PostForm.Get("propose") == "on" {
		scope += " " + scopePropose
	}
	m := a.mcpConf()
	now := time.Now()
	code := state.MCPSecret("", "")
	redirectHost := ""
	if u, err := url.Parse(req.redirect); err == nil {
		redirectHost = u.Host
	}
	err := a.MCP.AddCode(state.TokenHash(code), state.MCPCode{
		Grant: state.MCPGrant{User: p.user, Owner: p.owner(), ConsentAddr: a.consentAddr(a.mcpAddr(r)), Names: p.names, Typed: true, Auth: p.auth, ClientID: req.client.ID, ClientName: req.client.Name,
			RedirectHost: redirectHost, Scope: scope, Resource: m.URL, Expires: now.Add(m.GrantTTL), Idle: int64(m.IdleTTL.Seconds())},
		Redirect: req.redirect, Challenge: req.challenge, Expires: now.Add(mcpCodeTTL),
	})
	if err != nil {
		signedInPage(w, r, http.StatusServiceUnavailable, "../", en("not kept"), en("Try again shortly"), en("tempeh could not keep the grant: {error}"), "error", err.Error())
		return
	}
	if req.registered {
		_ = a.MCP.Allowed(req.client.ID)
	}
	a.mcpLog(r, slog.LevelInfo, "mcp client allowed", logship.StreamKey, logship.StreamAudit, "user", p.user,
		"client", req.client.Name, "client_id", clip(req.client.ID, 255), "redirect_host", redirectHost, "scope", scope)
	v := url.Values{"code": {code}}
	if req.state != "" {
		v.Set("state", req.state)
	}
	a.sendBack(w, r, req.redirect, v, req.client.Name, true) // the person decided
}

type consentView struct {
	L                                                             lang // the language shown
	Name, ClientID, ClientHost, RedirectHost, User, Role, Consent string
	Registered, LoopbackOnly, OtherSite, Operate, OperateAsked    bool
	Write, Propose, ProposeAsked, Proposals, FourEyes             bool
}

var consentTemplate = template.Must(template.New("consent").Funcs(pageFuncs).Parse(`<!doctype html>
<html lang="{{.L.Tag}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{.L.Tr "Allow {name}?" "name" .Name}} - Tempeh</title>
{{.Icons}}
<link rel="stylesheet" href="../tokens.css">
<link rel="stylesheet" href="../base.css">
<link rel="stylesheet" href="../app.css">
</head>
<body class="auth-body">
<main class="auth">
<div class="auth__panel consent">
<p class="auth__brand"><img src="../logo.svg" width="40" height="40" alt=""><span>Tempeh</span></p>
<h1 class="auth__title">{{.L.Tr "Allow “{name}” to use tempeh?" "name" .Name}}</h1>
<p class="auth__text">{{if .Operate}}{{.L.Tr "An MCP client asks to read tempeh, and to act on it, as you, {user} ({role})." "user" .User "role" .Role}}{{else}}{{.L.Tr "An MCP client asks to read tempeh as you, {user} ({role})." "user" .User "role" .Role}}{{end}}</p>
<dl class="consent__facts">
<dt>{{.L.Tr "Client"}}</dt><dd>{{if .Registered}}{{.L.Tr "registered without an address of its own ({id})" "id" .ClientID}}{{else}}<code>{{.ClientID}}</code>{{end}}</dd>
<dt>{{.L.Tr "Sends you back to"}}</dt><dd><code>{{.RedirectHost}}</code></dd>
</dl>
{{if .OtherSite}}<p class="consent__warn"><strong>{{.L.Tr "The client sends you back to another site than its own."}}</strong> {{.L.HTML "The name “{name}” is what it calls itself; only {host} vouches for it." "name" .Name "host" (code .ClientHost)}}</p>
{{end}}{{if .LoopbackOnly}}<p class="consent__warn"><strong>{{.L.Tr "This client runs on a computer, not on a website."}}</strong> {{.L.Tr "Any program on that computer could claim to be it."}}</p>
{{end}}{{if .Registered}}<p class="consent__warn"><strong>{{.L.Tr "This client registered itself."}}</strong> {{.L.Tr "No address vouches for its name."}}</p>
{{end}}<form class="auth__form consent__form" method="post">
<input type="hidden" name="consent" value="{{.Consent}}">
<fieldset class="consent__scopes">
<legend class="field__label">{{.L.Tr "It may"}}</legend>
<label class="consent__scope"><input type="checkbox" checked disabled> {{.L.Tr "read: traffic, decisions and their traces, bans, rules, status"}}</label>
{{if .Operate}}<label class="consent__scope"><input type="checkbox" name="operate" value="on"> {{.L.Tr "act: ban and unban addresses, forgive clients, challenge everyone, open a waiting room, purge a host's cache, end a bypass. Text in requests can try to steer the app into these; tick only if you need them."}}</label>
{{else if .OperateAsked}}<p class="auth__note">{{.L.Tr "It also asked to act on tempeh."}} {{if .Write}}{{.L.Tr "That takes the operator role."}}{{else}}{{.L.Tr "dashboard.mcp.write is off."}}{{end}}</p>
{{end}}{{if .Propose}}<label class="consent__scope"><input type="checkbox" name="propose" value="on"> {{if .FourEyes}}{{.L.Tr "propose: changes (rules, bot categories, thresholds, waiting-room events, wide bans) that tempeh makes only when another admin confirms them on the dashboard."}}{{else}}{{.L.Tr "propose: changes (rules, bot categories, thresholds, waiting-room events, wide bans) that tempeh makes only when you confirm them on the dashboard."}}{{end}}</label>
{{else if .ProposeAsked}}<p class="auth__note">{{.L.Tr "It also asked to propose changes."}} {{if .Proposals}}{{.L.Tr "That takes the operator role."}}{{else}}{{.L.Tr "dashboard.mcp.propose is off."}}{{end}}</p>
{{end}}</fieldset>
<p class="auth__note">{{.L.Tr "Only allow it if you started this yourself, just now, in that app. You can take it back on the dashboard under configure / access."}}</p>
<div class="consent__buttons">
<button class="btn btn--primary auth__go" type="submit" name="decision" value="allow">{{.L.Tr "Allow"}}</button>
<button class="btn auth__go" type="submit" name="decision" value="deny">{{.L.Tr "Deny"}}</button>
</div>
</form>
</div>
</main>
</body>
</html>
`))

func (a *API) consentPage(w http.ResponseWriter, r *http.Request, p who, req authzRequest) {
	host := req.client.Host()
	rh := ""
	if u, err := url.Parse(req.redirect); err == nil {
		rh = u.Host
	}
	v := struct {
		consentView
		Icons template.HTML
	}{consentView{L: langOf(r),
		Name: req.client.Name, ClientID: req.client.ID, ClientHost: host, RedirectHost: rh,
		User: p.user, Role: p.role.String(), Consent: a.consentToken(p.user, r.URL.RawQuery, time.Now().Add(consentTTL).Unix()),
		Registered: req.registered, LoopbackOnly: req.client.LoopbackOnly(),
		OtherSite:    !req.registered && !req.client.LoopbackOnly() && !clientmeta.SameSite(host, hostOnly(rh)),
		Operate:      req.operate,
		OperateAsked: !req.operate && hasScope(strings.Join(req.scopes, " "), scopeOperate),
		Write:        a.mcpConf().Write,
		Propose:      req.propose,
		ProposeAsked: !req.propose && hasScope(strings.Join(req.scopes, " "), scopePropose),
		Proposals:    a.mcpConf().Propose,
		FourEyes:     a.mcpConf().FourEyes,
	}, template.HTML(iconLinks("../"))} // #nosec G203 -- made here
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = consentTemplate.Execute(w, v)
}

func hostOnly(hostport string) string {
	if u, err := url.Parse("//" + hostport); err == nil {
		return u.Hostname()
	}
	return hostport
}
