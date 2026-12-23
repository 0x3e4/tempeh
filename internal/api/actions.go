package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/login"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
)

// actionHeader must be on every change from the dashboard. A form on
// another site can't set it, and fetch there would need a CORS preflight
// that nothing here answers.
//
// It must not start with X-Tempeh-: tempeh's edge drops those from every
// request it forwards, and the dashboard is often behind tempeh itself.
// legacyActionHeader is still taken, from scripts that send it directly.
const (
	actionHeader       = "Tempeh-Action"
	legacyActionHeader = "X-Tempeh-Action"
)

// actionAsked reports whether a request carries the action header.
func actionAsked(r *http.Request) bool {
	return r.Header.Get(actionHeader) != "" || r.Header.Get(legacyActionHeader) != ""
}

// dashboardAction lets a change through the dashboard, which has no token
// of its own: the authenticating proxy in front is what stands between the
// internet and these handlers. So it takes dashboard.actions, and only
// requests a page of the dashboard itself can have sent: the proxy's cookie
// goes along with anything a browser sends, from any site.
//
// need is the role the change takes (dashboard.roles).
func (a *API) dashboardAction(need Role, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := &a.Config().Dashboard
		p := whoFrom(r)
		note(r, "user", p.user, "role", p.role.String())
		switch {
		case p.role < need:
			writeErr(w, http.StatusForbidden, fmt.Sprintf("this takes the %s role; %s has %s (dashboard.roles)", need, p.user, p.role))
		case !cfg.Actions:
			writeErr(w, http.StatusForbidden, "changes through the dashboard are off: set dashboard.actions")
		case len(cfg.Hosts) == 0:
			writeErr(w, http.StatusForbidden, "dashboard.actions needs dashboard.hosts")
		case !actionAsked(r) || !sameOrigin(r, cfg.Hosts):
			// Say what was seen: behind proxies, the reason is rarely obvious.
			writeErr(w, http.StatusForbidden, fmt.Sprintf("not from a page of this dashboard (Origin %q, Host %q, Sec-Fetch-Site %q, %s %q)",
				r.Header.Get("Origin"), r.Host, r.Header.Get("Sec-Fetch-Site"), actionHeader, r.Header.Get(actionHeader)))
		default:
			h(w, r)
		}
	}
}

// sameOrigin says the request comes from a page on the host it asks. A
// browser says so in Sec-Fetch-Site, which no page can set and no proxy
// changes: that is enough, though a proxy in front may have renamed Host.
// Without it (an older browser), Origin must name the Host, or one of
// names, the dashboard.hosts.
func sameOrigin(r *http.Request, names []string) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "same-origin" {
		return false
	}
	origin, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || origin.Host == "" {
		return false
	}
	if site == "same-origin" {
		return true
	}
	if strings.EqualFold(origin.Host, r.Host) {
		return true
	}
	return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, origin.Host) })
}

// fromThisPage is sameOrigin for the editor's preview: its form posts into
// a sandboxed frame, so the browser sends "Origin: null" and says where the
// request came from only in Sec-Fetch-Site.
func fromThisPage(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin":
		return true
	case "":
		return sameOrigin(r, nil) // a browser without fetch metadata
	}
	return false
}

// dashboardUser is who acts on the dashboard: what the login proxy puts in
// header (dashboard.user_header), else fallback (dashboard.default_user).
// It names, it does not authenticate: the proxy in front decides who gets
// in, and must overwrite the header a client sends.
func dashboardUser(r *http.Request, header, fallback string) string {
	var u string
	if header != "" {
		u = strings.TrimSpace(r.Header.Get(header))
	}
	if u == "" {
		return fallback
	}
	return u[:min(len(u), 100)]
}

// withActions keeps a read to itself until the page may act on it.
func (a *API) withActions(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.Config().Dashboard.Actions {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}
}

// actions tells the page what it may offer.
func (a *API) actions(w http.ResponseWriter, r *http.Request) {
	full := a.Config()
	cfg := &full.Dashboard
	p := whoFrom(r)
	on := cfg.Actions && len(cfg.Hosts) > 0
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": on && p.role >= RoleOperator, // bans, bypass, rule modes, shared links
		"admin":   on && p.role >= RoleAdmin,    // rules, Sigma, hosts, routes, bot rules, reloads
		"share":   a.Edge.Shares != nil,
		"docs":    a.docsLink(),
		"user":    p.user,
		"unnamed": p.unnamed, // user is dashboard.default_user: the page shows it as a label, not a person
		"role":    p.role.String(),
		"granted": grantedBy(cfg.Roles, p.role, p.names),         // which of their names gave the role, or "default"
		"auth":    cfg.Auth,                                      // oidc: the page offers to sign out
		"audit":   a.Audit != nil && p.role >= RoleAdmin,         // the Audit page
		"backups": a.Backups != nil && on && p.role >= RoleAdmin, // the Backups page
		"config":  a.configFileState(),                           // where changes to what tempeh.yaml holds go
		"off":     full.Features.Off(),                           // features turned off: the page shows nothing of them
	})
}

// ---- bypass ------------------------------------------------------------------

// maxBypass bounds a bypass: nobody forgets one for longer than a day.
const maxBypass = 24 * time.Hour

// ---- hosts ------------------------------------------------------------------

// HostsReport is the answer of GET /v1/hosts: the names served, and where
// their requests go.
type HostsReport struct {
	Any    bool              `json:"any"`    // nothing is listed: every name is served
	Config []string          `json:"config"` // hosts in tempeh.yaml; changed there
	Added  []state.HostEntry `json:"added"`  // added here, by whom and when
	// Main is the upstream for names without a route of their own (the
	// local reverse proxy, usually); Via names the upstream of each that
	// has one.
	Main string            `json:"main"`
	Via  map[string]string `json:"via,omitempty"`
}

// HostsRequest is the body of POST /v1/hosts.
type HostsRequest struct {
	Names []string `json:"names"`
}

func (a *API) listHosts(w http.ResponseWriter, _ *http.Request) {
	fromConfig, _ := a.Edge.HostsList()
	added := a.Edge.Hosts.List()
	rep := HostsReport{Any: len(fromConfig)+len(added) == 0, Config: append([]string{}, fromConfig...), Added: added,
		Main: a.Edge.MainUpstream(), Via: map[string]string{}}
	names := append([]string{}, fromConfig...)
	for _, e := range added {
		names = append(names, e.Name)
	}
	for _, n := range names {
		if to, routed := a.Edge.Destination(n); routed {
			rep.Via[n] = to
		}
	}
	writeJSON(w, http.StatusOK, rep)
}

// addHosts adds names to those served. Whatever was served before stays:
// from a list that was empty (any name), the first names make every other
// one get 421, so the page sends the ones it served along.
func (a *API) addHosts(w http.ResponseWriter, r *http.Request) {
	var req HostsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if len(req.Names) == 0 || len(req.Names) > 200 {
		writeErr(w, http.StatusBadRequest, "names: 1 to 200 host names or *.domains")
		return
	}
	by := a.actor(r)
	fromConfig, _ := a.Edge.HostsList()
	now := time.Now()
	var entries []state.HostEntry
	var names []string
	for _, s := range req.Names {
		n, ok := config.HostPattern(s)
		if !ok {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("%q is not a host name, an address or *.domain", s))
			return
		}
		if slices.Contains(fromConfig, n) || slices.Contains(names, n) {
			continue
		}
		entries = append(entries, state.HostEntry{Name: n, By: by, Added: now})
		names = append(names, n)
	}
	note(r, "names", strings.Join(names, " "))
	if yes, handled := a.toFile(w); handled {
		return
	} else if yes {
		var changes []ConfigOp
		for _, n := range names {
			changes = append(changes, ConfigOp{Append: []string{"hosts"}, Item: n, Host: n})
		}
		if len(changes) > 0 && !a.inFile(w, r, changes...) {
			return
		}
		a.listHosts(w, r)
		return
	}
	if len(entries) > 0 {
		if err := a.Edge.Hosts.Add(entries...); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	a.listHosts(w, r)
}

func (a *API) removeHost(w http.ResponseWriter, r *http.Request) {
	n, ok := config.HostPattern(r.PathValue("name"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "name must be a host name, an address or *.domain")
		return
	}
	note(r, "name", n)
	if fromConfig, _ := a.Edge.HostsList(); slices.Contains(fromConfig, n) {
		yes, handled := a.toFile(w)
		switch {
		case handled:
		case !yes:
			writeErr(w, http.StatusConflict, n+" is in hosts in tempeh.yaml, which tempeh does not write: remove it there")
		case a.inFile(w, r, ConfigOp{Remove: []string{"hosts"}, Host: n}):
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}
	found, err := a.Edge.Hosts.Remove(n)
	switch {
	case err != nil:
		failed(w, err)
	case !found:
		writeErr(w, http.StatusNotFound, n+" was not added here")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---- routes -----------------------------------------------------------------

// RouteInfo is a route in tempeh.yaml. A host with a list has one per
// route, in their order (Order, from 1).
type RouteInfo struct {
	Host        string   `json:"host"`
	Order       int      `json:"order"`
	Name        string   `json:"name,omitempty"`
	Path        string   `json:"path,omitempty"`
	Methods     []string `json:"methods,omitempty"`
	When        string   `json:"when,omitempty"`
	Strip       bool     `json:"strip_prefix,omitempty"`
	Timeouts    string   `json:"timeouts,omitempty"`
	Balance     string   `json:"balance,omitempty"`
	Backend     string   `json:"backend,omitempty"`
	Upstream    string   `json:"upstream"`
	SendHost    string   `json:"send_host,omitempty"`
	SNIFromHost bool     `json:"sni_from_host,omitempty"`
	TLSVerify   string   `json:"tls_verify,omitempty"`
}

// RoutesReport is the answer of GET /v1/routes: the hosts with an upstream
// of their own, and where the rest go.
type RoutesReport struct {
	Main     string             `json:"main"`
	Config   []RouteInfo        `json:"config"`   // routes in tempeh.yaml; changed there
	Backends []BackendInfo      `json:"backends"` // backends in tempeh.yaml that routes name
	Added    []state.RouteEntry `json:"added"`    // added here, by whom and when
}

// BackendInfo is an entry of backends.
type BackendInfo struct {
	Name        string `json:"name"`
	Upstream    string `json:"upstream"`
	SendHost    string `json:"send_host,omitempty"`
	SNIFromHost bool   `json:"sni_from_host,omitempty"`
	TLSVerify   string `json:"tls_verify,omitempty"`
	Health      string `json:"health,omitempty"` // the health check's path
	Timeouts    string `json:"timeouts,omitempty"`
	Balance     string `json:"balance,omitempty"`
}

// RouteRequest is the body of POST /v1/routes.
type RouteRequest struct {
	Host        string `json:"host"`
	Upstream    string `json:"upstream"`
	SendHost    string `json:"send_host,omitempty"` // "" the visitor's, "upstream" the upstream's own, or a name
	SNIFromHost bool   `json:"sni_from_host,omitempty"`
	TLSVerify   string `json:"tls_verify,omitempty"` // "" as upstream_tls_verify
}

func (a *API) listRoutes(w http.ResponseWriter, _ *http.Request) {
	cfg := a.Config()
	rep := RoutesReport{Main: a.Edge.MainUpstream(), Config: []RouteInfo{}, Backends: []BackendInfo{}, Added: a.Edge.Routes.List()}
	for host, list := range cfg.Routes {
		for i, r := range list {
			info := RouteInfo{Host: host, Order: i + 1, Name: r.Name, Path: r.Path, Methods: r.Methods, When: r.When, Strip: r.StripPrefix,
				Timeouts: r.Timeout.String(), Balance: r.Balance.String(), Backend: r.Backend}
			if r.Backend == "" {
				info.Upstream, info.SendHost, info.SNIFromHost, info.TLSVerify = redactURLs(r.Upstream), r.Host, r.SNIFromHost, r.TLSVerify
			} else {
				info.Upstream = redactURLs(cfg.Backends[r.Backend].Upstream)
			}
			rep.Config = append(rep.Config, info)
		}
	}
	slices.SortFunc(rep.Config, func(x, y RouteInfo) int {
		if c := strings.Compare(x.Host, y.Host); c != 0 {
			return c
		}
		return x.Order - y.Order
	})
	for name, b := range cfg.Backends {
		rep.Backends = append(rep.Backends, BackendInfo{Name: name, Upstream: redactURLs(b.Upstream), SendHost: b.Host,
			SNIFromHost: b.SNIFromHost, TLSVerify: b.TLSVerify, Health: b.Health.Path, Timeouts: b.Timeout.String(), Balance: b.Balance.String()})
	}
	slices.SortFunc(rep.Backends, func(x, y BackendInfo) int { return strings.Compare(x.Name, y.Name) })
	for i := range rep.Added {
		rep.Added[i].Upstream = redactURL(rep.Added[i].Upstream)
	}
	writeJSON(w, http.StatusOK, rep)
}

// refusedUpstream says why a route added here may not go to host, an
// address or a name: what edge.RefusedRouteAddr refuses, for any address
// the name resolves to now. A name that does not resolve yet is let
// through; the edge checks every address it connects to as well, which
// also catches a name that resolves to something else later.
func refusedUpstream(ctx context.Context, u *url.URL, allow config.Allow) string {
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 80
		if u.Scheme == "https" {
			port = 443
		}
	}
	// upstream_allow lets an address through, as at every connection.
	refused := func(ip netip.Addr) string {
		if allow.Allows(netip.AddrPortFrom(ip.Unmap(), uint16(port))) {
			return ""
		}
		return edge.RefusedRouteAddr(ip)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if why := refused(ip); why != "" {
			return host + " is " + why
		}
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	for _, ip := range ips {
		if why := refused(ip); why != "" {
			return host + " resolves to " + ip.String() + ", " + why
		}
	}
	return ""
}

// redactURL drops credentials and the query from an upstream for showing.
func redactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

// redactURLs is redactURL for each address of an upstream, comma separated.
func redactURLs(l config.Upstreams) string {
	out := make([]string, len(l))
	for i, a := range l {
		out[i] = redactURL(a.URL)
	}
	return strings.Join(out, ", ")
}

// addRoute sends a host's requests to an upstream of its own: an external
// service rather than the local reverse proxy. Whoever may change the
// dashboard may publish what tempeh can reach, but not the link-local
// addresses where clouds keep their metadata and credentials.
func (a *API) addRoute(w http.ResponseWriter, r *http.Request) {
	var req RouteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	cfg := a.Config()
	host, _, err := config.CheckRoute(req.Host, config.Route{Upstream: config.Upstreams{{URL: req.Upstream}}, Host: req.SendHost, SNIFromHost: req.SNIFromHost, TLSVerify: req.TLSVerify}, cfg.UpstreamTLSVerify, cfg.UpstreamPostQuantum)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, _ := url.Parse(req.Upstream)
	if why := refusedUpstream(r.Context(), u, cfg.UpstreamAllowed()); why != "" {
		writeErr(w, http.StatusBadRequest, "upstream: "+why)
		return
	}
	if strings.Contains(req.SendHost, "/") || strings.ContainsAny(req.SendHost, " \t\r\n") {
		writeErr(w, http.StatusBadRequest, "send_host: empty, upstream, or a host name")
		return
	}
	note(r, "host", host, "upstream", redactURL(req.Upstream), "send_host", req.SendHost, "tls_verify", req.TLSVerify)
	if yes, handled := a.toFile(w); handled {
		return
	} else if yes {
		if list, there := cfg.Routes[host]; there && !simpleRoute(list) {
			writeErr(w, http.StatusConflict, host+" has routes with conditions or a backend in tempeh.yaml: change them there")
			return
		}
		// guarded: the edge checks every connection of it, as of a route kept
		// in the data directory (whoever may change the dashboard may not
		// point tempeh at its own ports or at instance metadata).
		route := map[string]any{"upstream": req.Upstream, "guarded": true}
		if req.SendHost != "" {
			route["host"] = req.SendHost
		}
		if req.SNIFromHost {
			route["sni_from_host"] = true
		}
		if req.TLSVerify != "" {
			route["tls_verify"] = req.TLSVerify
		}
		changes := []ConfigOp{{Set: []string{"routes", host}, Value: route, KeyHost: true}}
		if a.Edge.HostsListed() && !a.Edge.Serves(host) {
			changes = append(changes, ConfigOp{Append: []string{"hosts"}, Item: host, Host: host})
		}
		if !a.inFile(w, r, changes...) {
			return
		}
		_, _ = a.Edge.Routes.Remove(host) // one kept here before is the file's now
		a.listRoutes(w, r)
		return
	}
	if _, fixed := cfg.Routes[host]; fixed {
		writeErr(w, http.StatusConflict, host+" has a route in tempeh.yaml: change it there")
		return
	}
	by := a.actor(r)
	e := state.RouteEntry{Host: host, Upstream: req.Upstream, SendHost: req.SendHost, SNIFromHost: req.SNIFromHost, TLSVerify: req.TLSVerify, By: by, Added: time.Now()}
	if err := a.Edge.Routes.Set(e); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A route for a name that is not served would never be taken.
	if a.Edge.HostsListed() && !a.Edge.Serves(host) {
		if err := a.Edge.Hosts.Add(state.HostEntry{Name: host, By: by, Added: e.Added}); err != nil {
			writeErr(w, http.StatusInternalServerError, "route added, but "+host+" is not served: "+err.Error())
			return
		}
	}
	a.listRoutes(w, r)
}

func (a *API) removeRoute(w http.ResponseWriter, r *http.Request) {
	host, _, err := config.CheckRoute(r.PathValue("host"), config.Route{Upstream: config.Upstreams{{URL: "http://x"}}}, config.TLSVerifyFull, "")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "host must be a host name or *.domain")
		return
	}
	note(r, "host", host)
	if _, fixed := a.Config().Routes[host]; fixed {
		yes, handled := a.toFile(w)
		switch {
		case handled:
		case !yes:
			writeErr(w, http.StatusConflict, host+" has a route in tempeh.yaml, which tempeh does not write: change it there")
		default:
			// Every route of the host goes: they are one entry there.
			if !a.inFile(w, r, ConfigOp{Delete: []string{"routes", host}, KeyHost: true}) {
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}
	found, err := a.Edge.Routes.Remove(host)
	switch {
	case err != nil:
		failed(w, err)
	case !found:
		writeErr(w, http.StatusNotFound, "no route was added here for "+host)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// BypassRequest is the body of POST /v1/bypass.
type BypassRequest struct {
	Host   string `json:"host"` // empty or "*": all hosts
	Mode   string `json:"mode"` // empty, "attack" to challenge everyone, or "wait" for the waiting room
	TTL    string `json:"ttl"`
	Reason string `json:"reason"`
}

func (a *API) listBypass(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.Edge.Bypass.List())
}

// bypassHost normalizes what names a bypass: a host, *.domain or all hosts.
func bypassHost(s string) (string, bool) {
	switch s {
	case "", "all", state.AllHosts:
		return state.AllHosts, true
	}
	if rest, ok := strings.CutPrefix(s, "*."); ok {
		h := stats.Host(rest)
		return "*." + h, h != ""
	}
	h := stats.Host(s)
	return h, h != ""
}

func (a *API) setBypass(w http.ResponseWriter, r *http.Request) {
	var req BypassRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	host, ok := bypassHost(req.Host)
	if !ok {
		writeErr(w, http.StatusBadRequest, "host must be a host name, *.domain or all")
		return
	}
	ttl, err := time.ParseDuration(req.TTL)
	if err != nil || ttl < time.Minute || ttl > maxBypass {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("ttl must be between 1m and %s", maxBypass))
		return
	}
	if req.Mode != "" && req.Mode != state.ModeAttack && req.Mode != state.ModeWait {
		writeErr(w, http.StatusBadRequest, "mode must be empty, attack or wait")
		return
	}
	if req.Mode == state.ModeWait && a.roomsOff(w) {
		return
	}
	// What an MCP client set is told by its reason: nobody else's starts so.
	_, fromMCP := r.Context().Value(mcpGrantKey{}).(state.MCPGrant)
	if !fromMCP && strings.HasPrefix(req.Reason, mcpReason) {
		writeErr(w, http.StatusBadRequest, "reason: "+strings.TrimSpace(mcpReason)+" at its start marks what an MCP client set")
		return
	}
	if fromMCP && req.Mode == "" {
		writeErr(w, http.StatusForbidden, "an MCP client never turns protection off") // no tool asks it; again here
		return
	}
	now := time.Now()
	by := a.actor(r)
	e := state.Bypass{Host: host, Mode: req.Mode, Until: now.Add(ttl), Reason: req.Reason, By: by, Created: now}
	note(r, "host", host, "mode", req.Mode, "ttl", req.TTL, "reason", req.Reason)
	set := a.Edge.Bypass.Set
	if fromMCP {
		// The tool checked this worker's copy; checked again here with
		// what every worker set, under the lock.
		set = func(e state.Bypass) error {
			return a.Edge.Bypass.SetChecked(e, func(entries map[string]state.Bypass) error {
				list := make([]state.Bypass, 0, len(entries))
				for _, b := range entries {
					list = append(list, b)
				}
				return mcpBypassRefused(covering(host, list), host, e.Mode, e.Until, roomsOffered(a))
			})
		}
	}
	var refused mcpRefusal
	if err := set(e); errors.As(err, &refused) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		failed(w, err)
		return
	}
	if a.Edge.Notifier.Enabled(notify.Bypass) {
		a.Edge.Notifier.Notify(notify.Event{Kind: notify.Bypass, Severity: notify.Warning,
			Title: bypassTitle(e) + notify.Untrusted(bypassName(host), 80),
			Lines: []string{"for " + ttl.String() + ", by " + notify.Untrusted(by, 80), "reason: " + notify.Untrusted(req.Reason, 120)}})
	}
	writeJSON(w, http.StatusCreated, e)
}

func bypassTitle(e state.Bypass) string {
	if e.Mode == state.ModeAttack {
		return "challenging everyone on "
	}
	if e.Mode == state.ModeWait {
		return "waiting room open on "
	}
	return "protection off for "
}

func bypassName(host string) string {
	if host == state.AllHosts {
		return "every host"
	}
	return host
}

func (a *API) removeBypass(w http.ResponseWriter, r *http.Request) {
	host, ok := bypassHost(r.PathValue("host"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "host must be a host name, *.domain or all")
		return
	}
	note(r, "host", host)
	ended := "protection back on for "
	for _, b := range a.Edge.Bypass.List() {
		if b.Host == host && b.Mode == state.ModeWait {
			ended = "waiting room closed on "
		}
	}
	remove := a.Edge.Bypass.Remove
	if _, fromMCP := r.Context().Value(mcpGrantKey{}).(state.MCPGrant); fromMCP {
		// The tool checked this worker's copy; checked again here with
		// what every worker set, under the lock: a person may have put
		// their own attack mode or waiting room in its place since.
		remove = func(host string) (bool, error) {
			return a.Edge.Bypass.RemoveChecked(host, func(entries map[string]state.Bypass) error {
				if b, ok := entries[host]; ok && (b.Mode == state.ModeAttack || b.Mode == state.ModeWait) && !strings.HasPrefix(b.Reason, mcpReason) {
					return refusal("a person started %s on %s: end it on the dashboard", modeName(b.Mode), clip(host, 64))
				}
				return nil
			})
		}
	}
	found, err := remove(host)
	var refused mcpRefusal
	switch {
	case errors.As(err, &refused):
		writeErr(w, http.StatusConflict, err.Error())
	case err != nil:
		failed(w, err)
	case !found:
		msg := "no bypass for " + bypassName(host)
		if host == state.AllHosts {
			msg = "no bypass that covers every host" // not "for every host": that reads as some host having none
		}
		writeErr(w, http.StatusNotFound, msg)
	default:
		if a.Edge.Notifier.Enabled(notify.Bypass) {
			a.Edge.Notifier.Notify(notify.Event{Kind: notify.Bypass, Severity: notify.Success,
				Title: ended + notify.Untrusted(bypassName(host), 80)})
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---- policy rules --------------------------------------------------------------

// CustomPolicy is a CEL rule added at runtime, with its source for editing.
type CustomPolicy struct {
	ID     string `json:"id"`
	Title  string `json:"title,omitempty"`
	Source string `json:"source"`
	Mode   string `json:"mode,omitempty"` // effective, if loaded
	Hits   uint64 `json:"hits"`
	Loaded bool   `json:"loaded"`
	Error  string `json:"error,omitempty"`
}

func (a *API) policyDir(w http.ResponseWriter) (string, bool) {
	dir := a.Config().CustomPolicies()
	if dir == "" {
		writeErr(w, http.StatusConflict, "rules can't be added: set policies_dir, or state.bans_file, to a writable place")
		return "", false
	}
	return dir, true
}

// wrapRule and unwrapRule turn one rule's YAML into a rule file and back,
// keeping it as it was written.
func wrapRule(src string) string {
	lines := strings.Split(strings.TrimRight(src, "\n"), "\n")
	var b strings.Builder
	b.WriteString("rules:\n")
	for i, l := range lines {
		switch {
		case i == 0:
			b.WriteString("  - " + l + "\n")
		case l == "":
			b.WriteString("\n")
		default:
			b.WriteString("    " + l + "\n")
		}
	}
	return b.String()
}

func unwrapRule(file string) string {
	lines := strings.Split(strings.TrimPrefix(file, "rules:\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimPrefix(strings.TrimPrefix(l, "  - "), "    ")
	}
	return strings.Join(lines, "\n")
}

// loadError is why a rule file does not load, as the loader reads it: what
// the dashboard shows for an added rule that is not among the loaded ones.
func loadError(data []byte) error {
	var f policy.File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return err
	}
	if len(f.Rules) == 0 {
		return errors.New("no rule in the file")
	}
	for _, s := range f.Rules {
		if _, err := policy.Compile(s, ""); err != nil {
			return err
		}
	}
	return nil // fine, and loaded with the next reload
}

func (a *API) listPolicies(w http.ResponseWriter, _ *http.Request) {
	out := []CustomPolicy{}
	dir := a.Config().CustomPolicies()
	if dir == "" {
		writeJSON(w, http.StatusOK, out)
		return
	}
	files, _ := policy.Expand([]string{dir})
	for _, f := range files {
		p := CustomPolicy{ID: strings.TrimSuffix(filepath.Base(f), filepath.Ext(f))}
		data, err := os.ReadFile(f)
		if err == nil {
			p.Source = unwrapRule(string(data))
			var spec policy.Spec
			if spec, err = policySpec(p.Source); err == nil {
				p.ID, p.Title = spec.ID, spec.Title
				if st, ok := a.findRule(spec.ID); ok {
					p.Loaded, p.Mode, p.Hits = true, string(st.Mode), st.Hits
				}
			}
			if err == nil && !p.Loaded {
				err = loadError(data)
			}
		}
		if err != nil {
			p.Error = err.Error()
		}
		out = append(out, p)
	}
	writeJSON(w, http.StatusOK, out)
}

// modeKeep, as ?mode= of a rule added, keeps the mode of the added rule it
// replaces: an edit of a rule in enforce stays in enforce. A new rule
// starts in shadow, as without it.
const modeKeep = "keep"

// addMode reads ?mode= of a rule being added: shadow (the default) shows
// what it would do first; enforce or off; rule, what the rule itself says
// (returned as ""); keep, see modeKeep.
func addMode(w http.ResponseWriter, r *http.Request) (string, bool) {
	switch mode := r.URL.Query().Get("mode"); mode {
	case "":
		return string(engine.ModeShadow), true
	case "rule":
		return "", true
	case modeKeep, string(engine.ModeShadow), string(engine.ModeEnforce), string(engine.ModeOff):
		return mode, true
	}
	writeErr(w, http.StatusBadRequest, "mode must be shadow, enforce, off, rule or keep")
	return "", false
}

// setAddedMode sets the mode of a rule just written. replaced says whether
// its file was there before: keep then leaves the mode as it is, and puts a
// new rule in shadow.
func (a *API) setAddedMode(id, mode string, replaced bool) error {
	if mode == modeKeep {
		if replaced {
			return nil
		}
		mode = string(engine.ModeShadow)
	}
	return a.Modes.Set(id, engine.Mode(mode))
}

// fileThere reports whether a file is there (anything but "not there" counts:
// a rule whose file cannot be read is not taken for a new one).
func fileThere(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, os.ErrNotExist)
}

// addPolicy stores a CEL rule, in the YAML of a rule file's entry, and
// reloads. Its id decides whether it is new or replaces one added earlier.
// ?mode= sets its mode (addMode).
func (a *API) addPolicy(w http.ResponseWriter, r *http.Request) {
	dir, ok := a.policyDir(w)
	if !ok {
		return
	}
	mode, ok := addMode(w, r)
	if !ok {
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRuleBytes))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "rule too large")
		return
	}
	a.storePolicy(w, r, dir, string(data), mode)
}

// storePolicy checks a rule, writes it to dir, passes it on and reloads.
func (a *API) storePolicy(w http.ResponseWriter, r *http.Request, dir, src, mode string) {
	spec, err := policySpec(src)
	if err == nil {
		_, err = policy.Compile(spec, "")
	}
	if err == nil && wrappedRule(src) {
		// Copied from a policy file: store the entry, or wrapRule wraps it
		// twice and the file holds a rule without an id.
		src, err = policyEntry([]byte(src), spec.ID)
	}
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "invalid rule: "+err.Error())
		return
	}
	id := spec.ID
	note(r, "rule", id, "mode", mode, "title", spec.Title)
	if !ruleID.MatchString(id) {
		writeErr(w, http.StatusUnprocessableEntity, "the rule needs an id of letters, digits, '.', '_' or '-'")
		return
	}
	path := filepath.Join(dir, id+".yml")
	if st, exists := a.findRule(id); exists && filepath.Clean(st.File) != filepath.Clean(path) {
		writeErr(w, http.StatusConflict, fmt.Sprintf("rule id %s is already used by %s", id, st.File))
		return
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		failed(w, err)
		return
	}
	replaced := fileThere(path)
	file := wrapRule(src)
	if err := state.WriteFileAtomic(path, []byte(file), 0o640); err != nil {
		failed(w, err)
		return
	}
	// Its mode first: another worker takes the rule up from the store
	// the moment it is there, and must not load it in an override left
	// over from an earlier rule of the id.
	if err := a.setAddedMode(id, mode, replaced); err != nil {
		failed(w, err)
		return
	}
	if a.PolicyStore != nil {
		if err := a.PolicyStore.Put(id, file); err != nil {
			writeErr(w, http.StatusInternalServerError, "rule saved here, not passed on to the other workers: "+err.Error())
			return
		}
	}
	if _, err := a.Reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, "rule saved, reload failed: "+err.Error())
		return
	}
	st, loaded := a.findRule(id)
	if !loaded {
		writeErr(w, http.StatusInternalServerError, "rule saved but not loaded; see `tempeh ctl reload`")
		return
	}
	writeJSON(w, http.StatusCreated, st)
}

func (a *API) removePolicy(w http.ResponseWriter, r *http.Request) {
	dir, ok := a.policyDir(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	note(r, "rule", id)
	if !ruleID.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	err := os.Remove(filepath.Join(dir, id+".yml"))
	if errors.Is(err, os.ErrNotExist) {
		writeErr(w, http.StatusNotFound, "no added rule with id "+id)
		return
	}
	if err != nil {
		failed(w, err)
		return
	}
	if a.PolicyStore != nil {
		if err := a.PolicyStore.Delete(id); err != nil {
			writeErr(w, http.StatusInternalServerError, "rule removed here, not on the other workers: "+err.Error())
			return
		}
	}
	_ = a.Modes.Set(id, "")
	_ = a.RuleHits.Forget(id) // a rule added later under its id starts from zero
	if _, err := a.Reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, "rule removed, reload failed: "+err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- logins -----------------------------------------------------------------

func (a *API) logins(w http.ResponseWriter, _ *http.Request) {
	st := a.Edge.Logins.Status(time.Now())
	if st == nil {
		st = []login.Status{}
	}
	writeJSON(w, http.StatusOK, st)
}

// openapis lists the APIs of openapi.apis and what is known of their
// documents.
func (a *API) openapis(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.Edge.APIs.Status())
}

// apiEndpoints lists the endpoints tempeh learned for an API (?api=).
func (a *API) apiEndpoints(w http.ResponseWriter, r *http.Request) {
	eps, ok := a.Edge.APIs.Endpoints(r.URL.Query().Get("api"))
	if !ok {
		writeErr(w, http.StatusNotFound, "no such API in openapi.apis")
		return
	}
	writeJSON(w, http.StatusOK, eps)
}

// apiDraft writes what tempeh learned of an API (?api=) as an OpenAPI
// document, to download.
func (a *API) apiDraft(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("api")
	doc, ok := a.Edge.APIs.Draft(name, time.Now())
	if !ok {
		writeErr(w, http.StatusNotFound, "no such API in openapi.apis")
		return
	}
	file := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' {
			return c
		}
		return '-'
	}, name)
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Disposition", `attachment; filename="`+file+`.openapi.json"`)
	h.Set("Cache-Control", "no-store")
	w.Write(doc)
}

// ---- clients ----------------------------------------------------------------

// clientAddr reads the address in a path. Rules and the tracker get it only
// in this canonical form, however the caller wrote it.
// forgiveClient clears what a client earned: its reputation, and with it
// the place on the kernel blocklist, or its next request would put it back,
// and the bans tempeh made for it with their count (state.offender_bans).
// Bans an operator made stay: they were somebody's decision, and have
// their own way out.
func (a *API) forgiveClient(w http.ResponseWriter, r *http.Request) {
	addr, ok := a.clientAddr(w, r)
	if !ok {
		return
	}
	note(r, "client", a.shown(addr.String()))
	if a.Edge.Blocklist != nil {
		a.Edge.Blocklist.Remove(state.KernelPrefix(addr))
	}
	a.startOver(addr)
	w.WriteHeader(http.StatusNoContent)
}

// allowClient adds a rule that lets an address through, for good and past
// every rule. It is an ordinary added rule: Rules shows it, and it goes the
// same way as any other. The rule is written here, from the parsed address,
// so nothing a request carried ends up in a CEL expression.
func (a *API) allowClient(w http.ResponseWriter, r *http.Request) {
	dir, ok := a.policyDir(w)
	if !ok {
		return
	}
	addr, ok := a.clientAddr(w, r)
	if !ok {
		return
	}
	name := addr.String()
	if p := a.Edge.Privacy; p != nil {
		// The rule holds the address it lets through, as a ban does; what
		// the decisions record of it (its id and title), a pseudonym.
		name = p.Stable(addr.String())
	}
	id := "allow-client-" + strings.NewReplacer(".", "-", ":", "-").Replace(name)
	src := fmt.Sprintf("id: %s\ntitle: Never touch %s\nwhen: cidr(%q).containsIP(req.ip)\naction: allow\n",
		id, name, netip.PrefixFrom(addr, addr.BitLen()).String())
	a.storePolicy(w, r, dir, src, string(engine.ModeEnforce))
}

// dashboardActions adds what the dashboard may change to its mux.
func (a *API) dashboardActions(mux *http.ServeMux) {
	// op: what an incident needs (operator); adm: what changes the setup (admin).
	op := func(h http.HandlerFunc) http.HandlerFunc { return a.audited(a.dashboardAction(RoleOperator, h)) }
	adm := func(h http.HandlerFunc) http.HandlerFunc { return a.audited(a.dashboardAction(RoleAdmin, h)) }
	mux.HandleFunc("GET /api/actions", a.actions)
	mux.HandleFunc("GET /api/bypass", a.listBypass)
	mux.HandleFunc("GET /api/hosts", a.listHosts)
	mux.HandleFunc("GET /api/feeds", a.listFeeds)
	mux.HandleFunc("GET /api/notify", a.adminRead(a.getNotify))
	mux.HandleFunc("GET /api/services", a.adminRead(a.listServices))
	mux.HandleFunc("GET /api/lookups", a.adminRead(a.listLookups))
	mux.HandleFunc("GET /api/reports", a.adminRead(a.listReports))
	mux.HandleFunc("GET /api/routes", a.listRoutes)
	mux.HandleFunc("GET /api/routes/{host}/source", a.adminRead(a.routesSource))
	mux.HandleFunc("GET /api/backends/{name}/source", a.adminRead(a.backendSource))
	mux.HandleFunc("GET /api/routes/{host}/versions", a.adminRead(a.routesVersions))
	mux.HandleFunc("GET /api/routing/workers", a.adminRead(a.routingWorkers))
	mux.HandleFunc("GET /api/backends/{name}/versions", a.adminRead(a.backendVersions))
	// Plans change nothing: what a save would do, checked.
	mux.HandleFunc("POST /api/routes/{host}/plan", a.dashboardAction(RoleAdmin, a.planRoutes))
	mux.HandleFunc("POST /api/routes/{host}/try", a.dashboardAction(RoleAdmin, a.tryRoutes))
	mux.HandleFunc("POST /api/backends/{name}/plan", a.dashboardAction(RoleAdmin, a.planBackend))
	mux.HandleFunc("GET /api/servers", a.listServers)
	mux.HandleFunc("GET /api/bots", a.listBots)
	mux.HandleFunc("GET /api/blocklist", a.withActions(a.getBlocklist))
	mux.HandleFunc("GET /api/policies", a.listPolicies)
	mux.HandleFunc("GET /api/shares", a.listShares)
	mux.HandleFunc("GET /api/sigma", func(w http.ResponseWriter, r *http.Request) {
		if a.Config().Sigma.CustomDir == "" {
			writeJSON(w, http.StatusOK, []CustomRule{}) // nothing uploaded, not an error on every refresh
			return
		}
		a.listSigma(w, r)
	})
	mux.HandleFunc("POST /api/reload", adm(a.reload))
	mux.HandleFunc("POST /api/thresholds/preview", a.dashboardAction(RoleAdmin, a.previewThresholds)) // changes nothing
	mux.HandleFunc("GET /api/thresholds", a.getThresholds)
	mux.HandleFunc("PUT /api/thresholds", adm(a.setThresholds))
	mux.HandleFunc("DELETE /api/thresholds/hosts/{host}", adm(a.removeHostThresholds))
	mux.HandleFunc("PUT /api/network", adm(a.setNetwork))
	mux.HandleFunc("DELETE /api/network/hosts/{host}", adm(a.removeNetworkHost))
	mux.HandleFunc("POST /api/robots/preview", a.dashboardAction(RoleAdmin, a.previewRobots)) // changes nothing
	mux.HandleFunc("PUT /api/robots", adm(a.setRobots))
	mux.HandleFunc("DELETE /api/robots/hosts/{host}", adm(a.removeRobots))
	mux.HandleFunc("PUT /api/rooms/settings", adm(a.setRoomSettings))
	mux.HandleFunc("DELETE /api/rooms/settings/hosts/{host}", adm(a.removeRoomHost))
	mux.HandleFunc("PUT /api/rooms/events/{name}", adm(a.setRoomEvent))
	mux.HandleFunc("DELETE /api/rooms/events/{name}", adm(a.removeRoomEvent))
	mux.HandleFunc("PUT /api/rooms/paths/{name}", adm(a.setRoomPath))
	mux.HandleFunc("DELETE /api/rooms/paths/{name}", adm(a.removeRoomPath))
	mux.HandleFunc("PUT /api/rooms/except", adm(a.setRoomExcept))
	mux.HandleFunc("POST /api/sigma/sync", adm(a.syncSigma))
	mux.HandleFunc("POST /api/rule-sources", adm(a.addRuleSource))
	mux.HandleFunc("PUT /api/rule-sources/{name}", adm(a.setRuleSource))
	mux.HandleFunc("DELETE /api/rule-sources/{name}", adm(a.removeRuleSource))
	mux.HandleFunc("POST /api/rule-sources/{name}/sync", adm(a.syncRuleSource))
	mux.HandleFunc("POST /api/rule-sources/{name}/changes/{id}", adm(a.decideRuleChange))
	mux.HandleFunc("GET /api/rules/{id}/contribution", a.adminRead(a.contributeRule))
	mux.HandleFunc("GET /api/rule-sources/{name}/send/{id}", a.adminRead(a.previewRuleSend))
	mux.HandleFunc("POST /api/rule-sources/{name}/send/{id}", adm(a.sendRule))
	mux.HandleFunc("POST /api/rule-hub/inbox/{id}", adm(a.decideHubRule))
	mux.HandleFunc("PUT /api/rule-hub", adm(a.setRuleHub))
	mux.HandleFunc("DELETE /api/rule-hub", adm(a.removeRuleHub))
	mux.HandleFunc("POST /api/rule-hub/nodes", adm(a.addHubNode))
	mux.HandleFunc("DELETE /api/rule-hub/nodes/{id}", adm(a.removeHubNode))
	mux.HandleFunc("POST /api/clients/{ip}/forgive", op(a.forgiveClient))
	mux.HandleFunc("POST /api/clients/{ip}/allow", op(a.allowClient))
	mux.HandleFunc("POST /api/bypass", op(a.setBypass))
	mux.HandleFunc("DELETE /api/bypass/{host}", op(a.removeBypass))
	mux.HandleFunc("POST /api/pagescripts/known", op(a.knownOrigin))
	mux.HandleFunc("POST /api/pagescripts/forget", op(a.forgetOrigins))
	mux.HandleFunc("POST /api/hosts", adm(a.addHosts))
	mux.HandleFunc("DELETE /api/hosts/{name}", adm(a.removeHost))
	mux.HandleFunc("PUT /api/services/{id}/key", adm(a.setServiceKey))
	mux.HandleFunc("PUT /api/lookups/{id}", adm(a.setLookup))
	mux.HandleFunc("POST /api/lookups/{id}/check", adm(a.checkLookup))
	mux.HandleFunc("PUT /api/reports/abuseipdb", adm(a.setReports))
	mux.HandleFunc("POST /api/reports/abuseipdb/send", adm(a.reportByHand))
	mux.HandleFunc("PUT /api/notify", adm(a.setNotify))
	mux.HandleFunc("POST /api/notify/test", adm(a.testNotify))
	mux.HandleFunc("POST /api/feeds", adm(a.addFeed))
	mux.HandleFunc("DELETE /api/feeds/{name}", adm(a.removeFeed))
	mux.HandleFunc("POST /api/routes", adm(a.addRoute))
	mux.HandleFunc("DELETE /api/routes/{host}", adm(a.removeRoute))
	mux.HandleFunc("PUT /api/routes/{host}", adm(a.saveRoutes))
	mux.HandleFunc("POST /api/routing/confirm/{id}", adm(a.confirmRoutes))
	// AI agents (agents.go): Markdown and search per host, switched into
	// tempeh.yaml; a host's search crawled again now.
	mux.HandleFunc("GET /api/agents", a.listAgents)
	mux.HandleFunc("POST /api/agents/{host}", adm(a.setAgents))
	mux.HandleFunc("POST /api/agent-search/{host}/crawl", adm(a.crawlNow))
	// Snapshots of the setup (backup.go): read as the routes' sources are,
	// made, restored, exported and taken in as admin changes.
	mux.HandleFunc("GET /api/backups", a.adminRead(a.listBackups))
	mux.HandleFunc("GET /api/backups/{id}", a.adminRead(a.getBackup))
	mux.HandleFunc("POST /api/backups", adm(a.createBackup))
	mux.HandleFunc("POST /api/backups/{id}/restore", adm(a.restoreBackup))
	mux.HandleFunc("POST /api/backups/{id}/export", adm(a.exportBackup))
	mux.HandleFunc("POST /api/backups/import", adm(a.importBackup))
	mux.HandleFunc("DELETE /api/backups/{id}", adm(a.removeBackup))
	mux.HandleFunc("PUT /api/backends/{name}", adm(a.saveBackend))
	mux.HandleFunc("DELETE /api/backends/{name}", adm(a.removeBackend))
	mux.HandleFunc("POST /api/servers", op(a.setServer))
	mux.HandleFunc("GET /api/cache", a.cacheView)
	mux.HandleFunc("POST /api/cache/purge", op(a.purgeCache))
	mux.HandleFunc("PUT /api/bots/{category}", adm(a.setBotRule))
	mux.HandleFunc("DELETE /api/bots/{category}", adm(a.removeBotRule))
	mux.HandleFunc("POST /api/bans", op(a.addBan))
	mux.HandleFunc("DELETE /api/bans/{id}", op(a.removeBan))
	mux.HandleFunc("DELETE /api/blocklist", op(a.removeBlock))
	mux.HandleFunc("PATCH /api/rules/{id}", op(a.setRuleMode))
	mux.HandleFunc("POST /api/rules/{id}/exceptions", op(a.addException))
	mux.HandleFunc("DELETE /api/rules/{id}/exceptions", op(a.removeException))
	mux.HandleFunc("POST /api/policies", adm(a.addPolicy))
	mux.HandleFunc("DELETE /api/policies/{id}", adm(a.removePolicy))
	mux.HandleFunc("POST /api/sigma", adm(a.addSigma))
	mux.HandleFunc("DELETE /api/sigma/{id}", adm(a.removeSigma))
	mux.HandleFunc("POST /api/events/{id}/share", op(a.createShare))
	mux.HandleFunc("POST /api/shares", op(a.createShares))
	mux.HandleFunc("DELETE /api/shares/{id}", op(a.removeShare))
	mux.HandleFunc("GET /api/tokens", a.adminRead(a.listTokens))
	mux.HandleFunc("GET /api/mcp/grants", a.listMCPGrants) // enabled: false without dashboard.mcp
	mux.HandleFunc("DELETE /api/mcp/grants/{id}", a.audited(a.endMCPGrant))
	mux.HandleFunc("GET /api/mcp/proposals", a.listProposals)
	mux.HandleFunc("POST /api/mcp/proposals/{id}/confirm", op(a.confirmProposal)) // the kind's role and four_eyes: confirmRefused
	mux.HandleFunc("POST /api/mcp/proposals/{id}/reject", a.audited(a.rejectProposal))
	mux.HandleFunc("GET /api/mcp/endpoints", a.listMCPEndpoints)
	mux.HandleFunc("POST /api/mcp/endpoints", adm(a.addMCPEndpoint))
	mux.HandleFunc("PUT /api/mcp/endpoints/{name...}", adm(a.setMCPEndpoint))
	mux.HandleFunc("DELETE /api/mcp/endpoints/{name...}", adm(a.removeMCPEndpoint))
	mux.HandleFunc("POST /api/mcp/allow", adm(a.allowMCP))
	mux.HandleFunc("GET /api/openapi/apis", a.listAPIsConfig)
	mux.HandleFunc("POST /api/openapi/apis", adm(a.addOpenAPI))
	mux.HandleFunc("PUT /api/openapi/apis/{name...}", adm(a.setOpenAPI))
	mux.HandleFunc("DELETE /api/openapi/apis/{name...}", adm(a.removeOpenAPI))
	mux.HandleFunc("GET /api/audit", a.adminOnly(a.listAudit))
	mux.HandleFunc("POST /api/pages", adm(a.savePages))
	mux.HandleFunc("POST /api/pages/site", adm(a.refreshSite))
	mux.HandleFunc("POST /api/tokens", adm(a.createToken))
	mux.HandleFunc("DELETE /api/tokens/{id}", adm(a.removeToken))
}

// adminRead keeps a read to admins of a dashboard that may change things:
// the API tokens are theirs to see.
func (a *API) adminRead(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.Config().Dashboard.Actions || whoFrom(r).role < RoleAdmin {
			writeErr(w, http.StatusForbidden, "this takes the admin role")
			return
		}
		h(w, r)
	}
}
