package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/clientmeta"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

// tempeh's own MCP server (dashboard.mcp): MCP clients read tempeh and, for
// operators who allow it, act in the safe direction. tempeh is the OAuth
// 2.1 authorization server for it (RFC 8414, 9728, 8707, 9207, 7636 with
// S256 only, 7009, Client ID Metadata Documents; RFC 7591 only when
// dashboard.mcp.registration is on) and its resource server. People allow
// a client on the dashboard (mcpconsent.go), signed in as they are there.
//
// The listener answers clients only: the MCP endpoint, its metadata, the
// token endpoint. It never reads a login proxy's headers or the
// dashboard's cookies: only the bearer token says who calls, and the
// person's role is read again on every call from what the grant kept of
// them and dashboard.roles as they are now.

const (
	scopeRead    = "tempeh:read"
	scopeOperate = "tempeh:operate"
	// scopePropose: the client may propose changes a person confirms on
	// the dashboard (mcpproposals.go).
	scopePropose = "tempeh:propose"

	mcpCodeTTL      = time.Minute
	maxTokenBody    = 8 << 10
	tokenPerMinute  = 30 // token, revocation and registration requests an address may make
	maxRateKeys     = 10000
	oauthMetadataAS = "/.well-known/oauth-authorization-server"
	oauthMetadataPR = "/.well-known/oauth-protected-resource"
)

// mcpLimits are the MCP server's rate limits, per worker: by address for
// the OAuth endpoints, by grant for calls and for actions.
type mcpLimits struct {
	addrs  rateTable // by address (an IPv6 /64): the OAuth endpoints, the sign-ins waiting
	grants rateTable // by grant: calls and actions
}

// rateTable counts hits per key. When it is full, the key used least
// recently makes room: a flood of new keys pushes out the flood, not the
// clients that keep coming back.
type rateTable struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

// allow records a hit for key and reports whether it is within n per
// window.
func (l *rateTable) allow(key string, n int, window time.Duration, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil {
		l.hits = map[string][]time.Time{}
	}
	t := l.hits[key]
	i := 0
	for i < len(t) && now.Sub(t[i]) >= window {
		i++
	}
	t = t[i:]
	if len(t) >= n {
		l.hits[key] = t
		return false
	}
	if _, there := l.hits[key]; !there && len(l.hits) >= maxRateKeys {
		oldest, at := "", now
		for k, v := range l.hits {
			if len(v) == 0 {
				oldest = k
				break
			}
			if last := v[len(v)-1]; last.Before(at) {
				oldest, at = k, last
			}
		}
		delete(l.hits, oldest)
	}
	l.hits[key] = append(t, now)
	return true
}

// waitKey is the key of an address for the sign-ins it may keep waiting:
// an IPv6 /48, which a site has whole, so that one sender fills few of them.
func waitKey(a netip.Addr) string {
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(48)
		return p.String()
	}
	return a.String()
}

// consentAddr is what a grant keeps of where the person allowed it from,
// so an MCP client never bans them (banTarget): the address, or under
// privacy.addresses: pseudonymize, no address but the stable pseudonym of
// its /24 (IPv4) or /48 (IPv6), the widest an MCP ban may be. That guards
// the person's whole network, more than the address, and keeps none of it
// in the grants.
func (a *API) consentAddr(addr netip.Addr) string {
	if a.Edge == nil || a.Edge.Privacy == nil {
		return addr.String()
	}
	return a.Edge.Privacy.Stable(consentNet(addr))
}

// consentNet is the /24 or /48 an address is in, as consentAddr keeps it.
func consentNet(addr netip.Addr) string {
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	p, _ := addr.Prefix(bits)
	return p.String()
}

// rateKey is the key of an address: itself for IPv4, its /64 for IPv6,
// which one machine usually has whole.
func rateKey(a netip.Addr) string {
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// mcpConf is dashboard.mcp as in effect now.
func (a *API) mcpConf() *config.MCPServer { return &a.Config().Dashboard.MCP }

// issuer is the authorization server's identifier: the MCP URL's origin.
func issuer(m *config.MCPServer) string {
	u, _ := url.Parse(m.URL)
	return u.Scheme + "://" + u.Host
}

// sameResource compares a resource indicator with the MCP URL as RFC 3986
// would: scheme and host without case, the default port and a trailing
// slash ignored.
func sameResource(got, want string) bool {
	norm := func(s string) string {
		u, err := url.Parse(s)
		if err != nil || u.Fragment != "" || u.Host == "" {
			return "\x00" + s
		}
		host := strings.ToLower(u.Hostname())
		port := u.Port()
		scheme := strings.ToLower(u.Scheme)
		if port == "443" && scheme == "https" || port == "80" && scheme == "http" {
			port = ""
		}
		if port != "" {
			host = net.JoinHostPort(host, port)
		} else if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		q := ""
		if u.RawQuery != "" {
			q = "?" + u.RawQuery
		}
		return scheme + "://" + host + strings.TrimSuffix(u.EscapedPath(), "/") + q
	}
	return norm(got) == norm(want)
}

// scopes parses a scope parameter into the scopes tempeh knows; others
// (openid, offline_access) are left out, and none means read.
func scopes(s string) []string {
	var out []string
	for _, f := range strings.Fields(s) {
		if (f == scopeRead || f == scopeOperate || f == scopePropose) && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	if !slices.Contains(out, scopeRead) {
		out = append([]string{scopeRead}, out...) // whoever may act may read
	}
	return out
}

func hasScope(scope, want string) bool { return slices.Contains(strings.Fields(scope), want) }

// grantRole is what a grant may do now: the person's role as dashboard.roles
// read it today, at most what the scope allows.
func (a *API) grantRole(g state.MCPGrant) Role {
	d := &a.Config().Dashboard
	role := roleFor(d.Roles, g.Auth, grantNames(g))
	ceiling := RoleViewer
	if hasScope(g.Scope, scopeOperate) && d.MCP.Write {
		ceiling = RoleOperator
	}
	return min(role, ceiling)
}

// clientAllowed reports whether dashboard.mcp.clients lets this client in.
func (a *API) clientAllowed(clientID string, redirects []string) bool {
	return clientIn(a.mcpConf().Clients, clientID, redirects)
}

// clientIn reports whether list (dashboard.mcp.clients, as one reading of
// the config has it) lets this client in: an empty list lets every one.
func clientIn(list []string, clientID string, redirects []string) bool {
	if len(list) == 0 {
		return true
	}
	host := ""
	if clientmeta.IsURL(clientID) {
		if u, err := url.Parse(clientID); err == nil {
			host = u.Hostname()
		}
	}
	for _, e := range list {
		if strings.Contains(e, "/") {
			if e == clientID {
				return true
			}
			continue
		}
		if host != "" && strings.EqualFold(e, host) {
			return true
		}
		// A registered client (no URL of its own) by where it sends people.
		if host == "" && len(redirects) > 0 && !slices.ContainsFunc(redirects, func(r string) bool {
			u, err := url.Parse(r)
			return err != nil || !strings.EqualFold(u.Hostname(), e)
		}) {
			return true
		}
	}
	return false
}

// grantClientAllowed reports whether a grant's client may still be used:
// dashboard.mcp.clients as it is now, and for a registered client
// registration still on, judged by the host the consent sent people back to.
func (a *API) grantClientAllowed(g state.MCPGrant) bool {
	if clientmeta.IsURL(g.ClientID) {
		return a.clientAllowed(g.ClientID, nil)
	}
	return a.mcpConf().Registration && a.clientAllowed(g.ClientID, []string{"https://" + g.RedirectHost + "/"})
}

// ownedBy reports whether a grant is p's own.
func ownedBy(g state.MCPGrant, p who) bool {
	if g.Owner != "" {
		return g.Owner == p.owner()
	}
	return strings.EqualFold(g.User, p.user)
}

// mcpAddr is whom a request to the MCP listener comes from: the peer, or
// behind trusted_proxies the address they name.
func (a *API) mcpAddr(r *http.Request) netip.Addr {
	if a.Edge != nil {
		client, _ := a.Edge.Forwarded(r)
		return client
	}
	return peerOf(r.RemoteAddr)
}

func peerOf(remote string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap()
	}
	a, _ := netip.ParseAddr(remote)
	return a.Unmap()
}

// MCPHandler serves the MCP listener (dashboard.mcp.listen).
func (a *API) MCPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+oauthMetadataPR, a.resourceMetadata)
	mux.HandleFunc("GET "+oauthMetadataPR+"/{path...}", a.resourceMetadata)
	mux.HandleFunc("GET "+oauthMetadataAS, a.serverMetadata)
	mux.HandleFunc("POST /oauth/token", a.mcpToken)
	mux.HandleFunc("POST /oauth/revoke", a.mcpRevoke)
	mux.HandleFunc("POST /oauth/register", a.mcpRegister)
	mux.HandleFunc("/", a.mcpEndpoint) // the MCP URL's path; anything else 404s there
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := a.mcpConf()
		// A reload that took dashboard.mcp.listen away leaves the listener
		// up until the restart: it serves nothing meanwhile, since the
		// rest of dashboard.mcp (allow_from among it) is gone with it.
		if !m.Enabled() {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		// A page whose name was pointed at the listener (DNS rebinding)
		// sends its own name as Host.
		u, _ := url.Parse(m.URL)
		if !hostAllowed(r.Host, append([]string{u.Hostname()}, m.Hosts...)) {
			http.Error(w, "unknown host: dashboard.mcp.url and dashboard.mcp.hosts name the hosts this listener answers to", http.StatusMisdirectedRequest)
			return
		}
		if !m.AllowedFrom(a.mcpAddr(r)) {
			http.Error(w, "not from an address dashboard.mcp.allow_from lets in", http.StatusForbidden)
			return
		}
		// Clients call from their servers or their programs, which send no
		// Origin; a browser does, and only the issuer's own pages may.
		if o := r.Header.Get("Origin"); o != "" && !strings.EqualFold(o, issuer(m)) {
			http.Error(w, "Origin not allowed", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// resourceMetadata is the protected resource metadata (RFC 9728): where
// tokens for the MCP endpoint come from.
func (a *API) resourceMetadata(w http.ResponseWriter, r *http.Request) {
	m := a.mcpConf()
	u, _ := url.Parse(m.URL)
	if p := r.PathValue("path"); p != "" && "/"+p != u.Path {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 m.URL,
		"resource_name":            "tempeh",
		"authorization_servers":    []string{issuer(m)},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         a.scopesOffered(),
	})
}

func (a *API) scopesOffered() []string {
	out := []string{scopeRead}
	if a.mcpConf().Write {
		out = append(out, scopeOperate)
	}
	if a.mcpConf().Propose {
		out = append(out, scopePropose)
	}
	return out
}

// serverMetadata is the authorization server's metadata (RFC 8414).
func (a *API) serverMetadata(w http.ResponseWriter, _ *http.Request) {
	m := a.mcpConf()
	iss := issuer(m)
	md := map[string]any{
		"issuer":                                         iss,
		"authorization_endpoint":                         m.DashboardURL + "oauth/authorize",
		"token_endpoint":                                 iss + "/oauth/token",
		"revocation_endpoint":                            iss + "/oauth/revoke",
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"scopes_supported":                               a.scopesOffered(),
		"client_id_metadata_document_supported":          true,
		"authorization_response_iss_parameter_supported": true,
	}
	if m.Registration {
		md["registration_endpoint"] = iss + "/oauth/register"
	}
	writeJSON(w, http.StatusOK, md)
}

// oauthErr answers a token, revocation or registration request with an
// RFC 6749 error. The description is tempeh's own words, never the
// request's.
func oauthErr(w http.ResponseWriter, code int, err, desc string) {
	if code == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="tempeh"`)
	}
	writeJSON(w, code, map[string]string{"error": err, "error_description": desc})
}

// oauthForm reads a token-endpoint style form: urlencoded, small, no
// parameter twice (RFC 6749 3.2), no client secret (public clients only).
func oauthForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/x-www-form-urlencoded" {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "the body must be application/x-www-form-urlencoded")
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenBody)
	if err := r.ParseForm(); err != nil {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "the body could not be read")
		return nil, false
	}
	if len(r.URL.RawQuery) > 0 {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "parameters go in the body, not the URL")
		return nil, false
	}
	for _, v := range r.PostForm {
		if len(v) > 1 {
			oauthErr(w, http.StatusBadRequest, "invalid_request", "a parameter was sent more than once")
			return nil, false
		}
	}
	if r.Header.Get("Authorization") != "" || r.PostForm.Has("client_secret") || r.PostForm.Has("client_assertion") {
		oauthErr(w, http.StatusUnauthorized, "invalid_client", "tempeh takes public clients only: no client authentication")
		return nil, false
	}
	return r.PostForm, true
}

// oauthLimited applies the per-address budget of the OAuth endpoints.
func (a *API) oauthLimited(w http.ResponseWriter, r *http.Request) bool {
	if a.mcpLimit.addrs.allow("oauth:"+rateKey(a.mcpAddr(r)), tokenPerMinute, time.Minute, time.Now()) {
		return false
	}
	w.Header().Set("Retry-After", "60")
	oauthErr(w, http.StatusTooManyRequests, "slow_down", "too many requests from this address: wait a minute")
	return true
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// validVerifier: 43 to 128 characters of the unreserved set (RFC 7636 4.1).
func validVerifier(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	return true
}

// errGrantRefused is a check's "no" that the client sees as invalid_grant.
var errGrantRefused = errors.New("refused")

// mcpToken is the token endpoint: a code for tokens, or a refresh token
// for new ones.
func (a *API) mcpToken(w http.ResponseWriter, r *http.Request) {
	if a.oauthLimited(w, r) {
		return
	}
	f, ok := oauthForm(w, r)
	if !ok {
		return
	}
	m := a.mcpConf()
	w.Header().Set("Pragma", "no-cache")
	if res := f.Get("resource"); res != "" && !sameResource(res, m.URL) {
		oauthErr(w, http.StatusBadRequest, "invalid_target", "tempeh issues tokens for its MCP endpoint only")
		return
	}
	clientID := f.Get("client_id")
	if clientID == "" {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "client_id is missing")
		return
	}
	check := func(g state.MCPGrant) error {
		switch {
		case subtle.ConstantTimeCompare([]byte(g.ClientID), []byte(clientID)) != 1:
			return errGrantRefused
		case a.grantRole(g) == RoleNone:
			return errGrantRefused // the person lost their role since
		case !a.grantClientAllowed(g):
			return errGrantRefused // dashboard.mcp.clients or registration changed since
		}
		return nil
	}
	var (
		t   state.MCPTokens
		err error
	)
	switch f.Get("grant_type") {
	case "authorization_code":
		code, redirect, verifier := f.Get("code"), f.Get("redirect_uri"), f.Get("code_verifier")
		if code == "" || redirect == "" || !validVerifier(verifier) {
			oauthErr(w, http.StatusBadRequest, "invalid_request", "code, redirect_uri and a code_verifier of 43 to 128 characters are needed")
			return
		}
		t, err = a.MCP.Redeem(state.TokenHash(code), func(c state.MCPCode) error {
			if subtle.ConstantTimeCompare([]byte(c.Redirect), []byte(redirect)) != 1 ||
				subtle.ConstantTimeCompare([]byte(pkceS256(verifier)), []byte(c.Challenge)) != 1 {
				return errGrantRefused
			}
			return check(c.Grant)
		}, m.AccessTTL)
		if errors.Is(err, state.ErrMCPCodeUsed) {
			a.mcpAlarm(r, "an authorization code was used twice: the grant it made ended", clientID)
		}
	case "refresh_token":
		ask := f.Get("scope")
		t, err = a.MCP.Renew(f.Get("refresh_token"), func(g *state.MCPGrant) error {
			if err := check(*g); err != nil {
				return err
			}
			if ask != "" { // only narrower (RFC 6749 6)
				want := scopes(ask)
				if slices.ContainsFunc(want, func(s string) bool { return !hasScope(g.Scope, s) }) {
					return errGrantRefused
				}
				g.Scope = strings.Join(want, " ")
			}
			return nil
		}, m.AccessTTL)
		if errors.Is(err, state.ErrMCPRefreshReused) {
			a.mcpAlarm(r, "a refresh token was used again after it was replaced: someone else may hold a copy; the grant ended", clientID)
		}
	case "":
		oauthErr(w, http.StatusBadRequest, "invalid_request", "grant_type is missing")
		return
	default:
		oauthErr(w, http.StatusBadRequest, "unsupported_grant_type", "authorization_code or refresh_token")
		return
	}
	switch {
	case errors.Is(err, state.ErrNotShared):
		w.Header().Set("Retry-After", "5")
		oauthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "tempeh is waiting for Redis")
		return
	case err != nil && !errors.Is(err, errGrantRefused) && !errors.Is(err, state.ErrMCPCode) && !errors.Is(err, state.ErrMCPCodeUsed) &&
		!errors.Is(err, state.ErrMCPRefresh) && !errors.Is(err, state.ErrMCPRefreshReused) && !errors.Is(err, state.ErrMCPTooMany):
		a.mcpLog(r, slog.LevelError, "mcp token request failed", "err", err.Error())
		oauthErr(w, http.StatusInternalServerError, "server_error", "the grant could not be stored")
		return
	case err != nil:
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "the code or refresh token is not valid for this client, or has run out")
		return
	}
	a.mcpLog(r, slog.LevelInfo, "mcp tokens issued", "user", t.Grant.User, "client", clientLabel(t.Grant), "grant", t.Grant.ID, "grant_type", f.Get("grant_type"), "scope", t.Grant.Scope)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  t.Access,
		"token_type":    "Bearer",
		"expires_in":    int(time.Until(t.Grant.AccessExp).Seconds()),
		"refresh_token": t.Refresh,
		"scope":         t.Grant.Scope,
	})
}

// clientLabel names a grant's client for logs: its client_id URL's host, or
// its registered name.
func clientLabel(g state.MCPGrant) string {
	if u, err := url.Parse(g.ClientID); err == nil && clientmeta.IsURL(g.ClientID) {
		return u.Hostname()
	}
	return g.ClientName + " (registered)"
}

// mcpRevoke is the revocation endpoint (RFC 7009): a token, access or
// refresh, ends its grant. The answer is the same whatever the token.
func (a *API) mcpRevoke(w http.ResponseWriter, r *http.Request) {
	if a.oauthLimited(w, r) {
		return
	}
	f, ok := oauthForm(w, r)
	if !ok {
		return
	}
	if ended, err := a.MCP.Revoke(f.Get("token")); err == nil && ended {
		a.mcpLog(r, slog.LevelInfo, "mcp grant revoked by its client")
	}
	w.WriteHeader(http.StatusOK)
}

// mcpAlarm logs to the audit stream and alerts: a token turned up where it
// should not have.
func (a *API) mcpAlarm(r *http.Request, what, clientID string) {
	a.mcpLog(r, slog.LevelWarn, "mcp: "+what, logship.StreamKey, logship.StreamAudit, "client_id", clip(clientID, 200))
	if a.Edge != nil && a.Edge.Notifier.Enabled(notify.MCP) {
		a.Edge.Notifier.Notify(notify.Event{Kind: notify.MCP, Severity: notify.Warning, Title: "MCP: " + what,
			Lines: []string{"client: " + notify.Untrusted(clientID, 120), "from " + a.shown(a.mcpAddr(r).String())}})
	}
}

func (a *API) mcpLog(r *http.Request, level slog.Level, msg string, kv ...any) {
	a.auditLog().Log(r.Context(), level, msg, append(kv, "remote", a.shown(a.mcpAddr(r).String()))...)
}

// mcpRegister is dynamic client registration (RFC 7591), only when
// dashboard.mcp.registration is on: older clients that cannot name
// themselves by a metadata URL.
func (a *API) mcpRegister(w http.ResponseWriter, r *http.Request) {
	if !a.mcpConf().Registration {
		http.NotFound(w, r)
		return
	}
	if a.oauthLimited(w, r) {
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		oauthErr(w, http.StatusBadRequest, "invalid_client_metadata", "the body must be application/json")
		return
	}
	var raw json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTokenBody)).Decode(&raw); err != nil {
		oauthErr(w, http.StatusBadRequest, "invalid_client_metadata", "the body is not a JSON object of at most 8 KiB")
		return
	}
	c, err := clientmeta.Parse("", raw, true)
	if err != nil { // tempeh's own words: the request's values are not echoed
		oauthErr(w, http.StatusBadRequest, "invalid_client_metadata", "client_name: 1 to 100 printable characters; redirect_uris: 1 to 10, https or http to the loopback address; a public client (no secret, auth method none)")
		return
	}
	e, err := a.MCP.Register(c.Name, c.Redirects)
	if err != nil {
		if errors.Is(err, state.ErrMCPTooMany) {
			w.Header().Set("Retry-After", "3600")
			oauthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "too many registered clients waiting for a sign-in")
			return
		}
		failed(w, err)
		return
	}
	a.mcpLog(r, slog.LevelInfo, "mcp client registered", "client", e.Name, "client_id", e.ID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  e.ID,
		"client_id_issued_at":        e.Created.Unix(),
		"client_name":                e.Name,
		"redirect_uris":              e.Redirects,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

// bearer is the token of an Authorization: Bearer header, or "".
func bearer(r *http.Request) string {
	h := r.Header.Values("Authorization")
	if len(h) != 1 {
		return ""
	}
	scheme, tok, ok := strings.Cut(h[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" || strings.ContainsAny(tok, " \t") {
		return ""
	}
	return tok
}

// challenge answers a call without a usable token (RFC 6750, RFC 9728 5.1).
func (a *API) challenge(w http.ResponseWriter, code int, errCode, desc, scope string) {
	m := a.mcpConf()
	u, _ := url.Parse(m.URL)
	v := `Bearer resource_metadata="` + issuer(m) + oauthMetadataPR + u.Path + `"`
	if scope != "" {
		v += `, scope="` + scope + `"`
	}
	if errCode != "" {
		v += `, error="` + errCode + `", error_description="` + desc + `"`
	}
	w.Header().Set("WWW-Authenticate", v)
	writeJSON(w, code, map[string]string{"error": cmpOr(errCode, "unauthorized"), "error_description": cmpOr(desc, "a bearer token from tempeh's authorization server is needed")})
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// MCPGrantView is a grant as the dashboard and the admin API list it:
// without its tokens' hashes.
type MCPGrantView struct {
	ID           string    `json:"id"`
	User         string    `json:"user"`
	Client       string    `json:"client"` // as it calls itself
	ClientID     string    `json:"client_id"`
	Registered   bool      `json:"registered"` // dynamically, without a URL of its own
	RedirectHost string    `json:"redirect_host"`
	Scope        string    `json:"scope"`
	Role         string    `json:"role"`              // what it may do now
	Propose      bool      `json:"propose,omitempty"` // and whether it may propose changes now
	Created      time.Time `json:"created"`
	Refreshed    time.Time `json:"refreshed"`
	Expires      time.Time `json:"expires"`
}

// MCPGrants is what GET /api/mcp/grants and /v1/mcp/grants answer.
type MCPGrants struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url,omitempty"`
	Write   bool   `json:"write"`
	// Propose: dashboard.mcp.propose; FourEyes: dashboard.mcp.four_eyes.
	Propose  bool           `json:"propose,omitempty"`
	FourEyes bool           `json:"four_eyes,omitempty"`
	Grants   []MCPGrantView `json:"grants"`
}

func (a *API) grantViews(keep func(state.MCPGrant) bool) MCPGrants {
	m := a.mcpConf()
	out := MCPGrants{Enabled: m.Enabled() && a.MCP != nil, Write: m.Write, Propose: m.Propose, FourEyes: m.FourEyes, Grants: []MCPGrantView{}}
	if !out.Enabled {
		return out
	}
	out.URL = m.URL
	for _, g := range a.MCP.Grants() {
		if !keep(g) {
			continue
		}
		out.Grants = append(out.Grants, MCPGrantView{ID: g.ID, User: g.User, Client: g.ClientName, ClientID: g.ClientID,
			Registered: !clientmeta.IsURL(g.ClientID), RedirectHost: g.RedirectHost, Scope: g.Scope, Role: a.grantRole(g).String(),
			Propose: a.mayPropose(g), Created: g.Created, Refreshed: g.Refreshed, Expires: g.Expires})
	}
	return out
}

// listMCPGrants: an admin sees every grant, everyone else their own.
func (a *API) listMCPGrants(w http.ResponseWriter, r *http.Request) {
	p := whoFrom(r)
	if !strings.HasPrefix(r.URL.Path, "/api/") { // the admin API: its token's role decides (withRole)
		p.role = RoleAdmin
	}
	writeJSON(w, http.StatusOK, a.grantViews(func(g state.MCPGrant) bool {
		return p.role >= RoleAdmin || ownedBy(g, p)
	}))
}

// endMCPGrant ends a grant: an admin's any, everyone else's their own. On
// the dashboard it takes no dashboard.actions (taking back what one allowed
// is always safe) but, like every change there, a request from its pages.
func (a *API) endMCPGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "mcp_grant", id)
	dash := strings.HasPrefix(r.URL.Path, "/api/")
	p := whoFrom(r)
	if dash {
		note(r, "user", p.user, "role", p.role.String())
		if !actionAsked(r) || !sameOrigin(r, a.Config().Dashboard.Hosts) {
			writeErr(w, http.StatusForbidden, "not from a page of this dashboard")
			return
		}
	}
	g, ok := a.MCP.Grant(id)
	if !ok || dash && p.role < RoleAdmin && !ownedBy(g, p) {
		writeErr(w, http.StatusNotFound, "no such grant")
		return
	}
	if _, err := a.MCP.End(id); err != nil {
		failed(w, err)
		return
	}
	note(r, "grant_user", g.User, "client", clientLabel(g))
	w.WriteHeader(http.StatusNoContent)
}

// unbannable are the networks tempeh must not ban this way: the
// configuration's (config.Protected), and the ranges this worker fetched
// for a CDN (proxy_lists), which are trusted_proxies as well.
func (a *API) unbannable() []netip.Prefix {
	out := a.Config().Protected()
	if a.Edge != nil {
		out = append(out, a.Edge.CDN.Prefixes()...)
	}
	return out
}
