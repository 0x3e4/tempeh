package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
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
const actionHeader = "X-Tempeh-Action"

// dashboardAction lets a change through the dashboard, which has no token
// of its own: the authenticating proxy in front is what stands between the
// internet and these handlers. So it takes dashboard.actions, and only
// requests a page of the dashboard itself can have sent: the proxy's cookie
// goes along with anything a browser sends, from any site.
func (a *API) dashboardAction(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := &a.Config().Dashboard
		if cfg.UserHeader != "" {
			note(r, "user", dashboardUser(r, cfg.UserHeader))
		}
		switch {
		case !cfg.Actions:
			writeErr(w, http.StatusForbidden, "changes through the dashboard are off: set dashboard.actions")
		case len(cfg.Hosts) == 0:
			writeErr(w, http.StatusForbidden, "dashboard.actions needs dashboard.hosts")
		case r.Header.Get(actionHeader) == "" || !sameOrigin(r, cfg.Hosts):
			// Say what was seen: behind proxies, the reason is rarely obvious.
			writeErr(w, http.StatusForbidden, fmt.Sprintf("not from a page of this dashboard (Origin %q, Host %q, Sec-Fetch-Site %q, %s %q)",
				r.Header.Get("Origin"), r.Host, r.Header.Get("Sec-Fetch-Site"), actionHeader, r.Header.Get(actionHeader)))
		case cfg.UserHeader != "" && dashboardUser(r, cfg.UserHeader) == "":
			// The proxy names who acts; a request it didn't name came
			// around it, or the proxy lost the header.
			writeErr(w, http.StatusForbidden, "no user in "+cfg.UserHeader+": the proxy in front must set it")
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

func dashboardUser(r *http.Request, header string) string {
	u := r.Header.Get(header)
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
	cfg := &a.Config().Dashboard
	out := map[string]any{"enabled": cfg.Actions && len(cfg.Hosts) > 0}
	if cfg.UserHeader != "" {
		out["user"] = dashboardUser(r, cfg.UserHeader)
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- bypass ------------------------------------------------------------------

// maxBypass bounds a bypass: nobody forgets one for longer than a day.
const maxBypass = 24 * time.Hour

// ---- hosts ------------------------------------------------------------------

// HostsReport is the answer of GET /v1/hosts: the names served.
type HostsReport struct {
	Any    bool              `json:"any"`    // nothing is listed: every name is served
	Config []string          `json:"config"` // hosts in tempeh.yaml; changed there
	Added  []state.HostEntry `json:"added"`  // added here, by whom and when
}

// HostsRequest is the body of POST /v1/hosts.
type HostsRequest struct {
	Names []string `json:"names"`
}

func (a *API) listHosts(w http.ResponseWriter, _ *http.Request) {
	fromConfig, _ := a.Edge.HostsList()
	added := a.Edge.Hosts.List()
	writeJSON(w, http.StatusOK, HostsReport{Any: len(fromConfig)+len(added) == 0, Config: append([]string{}, fromConfig...), Added: added})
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
	by := "admin api"
	if h := a.Config().Dashboard.UserHeader; h != "" && strings.HasPrefix(r.URL.Path, "/api/") {
		by = dashboardUser(r, h)
	}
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
		writeErr(w, http.StatusConflict, n+" is in hosts in tempeh.yaml: remove it there")
		return
	}
	found, err := a.Edge.Hosts.Remove(n)
	switch {
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
	case !found:
		writeErr(w, http.StatusNotFound, n+" was not added here")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// BypassRequest is the body of POST /v1/bypass.
type BypassRequest struct {
	Host   string `json:"host"` // empty or "*": all hosts
	Mode   string `json:"mode"` // empty, or "attack" to challenge everyone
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
	if req.Mode != "" && req.Mode != state.ModeAttack {
		writeErr(w, http.StatusBadRequest, "mode must be empty or attack")
		return
	}
	now := time.Now()
	by := "admin api"
	if h := a.Config().Dashboard.UserHeader; h != "" && strings.HasPrefix(r.URL.Path, "/api/") {
		by = dashboardUser(r, h)
	}
	e := state.Bypass{Host: host, Mode: req.Mode, Until: now.Add(ttl), Reason: req.Reason, By: by, Created: now}
	note(r, "host", host, "mode", req.Mode, "ttl", req.TTL, "reason", req.Reason)
	if err := a.Edge.Bypass.Set(e); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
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
	return "protection off for "
}

func bypassName(host string) string {
	if host == state.AllHosts {
		return "all hosts"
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
	found, err := a.Edge.Bypass.Remove(host)
	switch {
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
	case !found:
		writeErr(w, http.StatusNotFound, "no bypass for "+bypassName(host))
	default:
		if a.Edge.Notifier.Enabled(notify.Bypass) {
			a.Edge.Notifier.Notify(notify.Event{Kind: notify.Bypass, Severity: notify.Success,
				Title: "protection back on for " + notify.Untrusted(bypassName(host), 80)})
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
		}
		if err != nil {
			p.Error = err.Error()
		}
		out = append(out, p)
	}
	writeJSON(w, http.StatusOK, out)
}

// addPolicy stores a CEL rule, in the YAML of a rule file's entry, and
// reloads. Its id decides whether it is new or replaces one added earlier.
// ?mode= sets its mode: shadow (default) shows what it would do first,
// enforce, off, or "rule" for what the rule itself says.
func (a *API) addPolicy(w http.ResponseWriter, r *http.Request) {
	dir, ok := a.policyDir(w)
	if !ok {
		return
	}
	mode := r.URL.Query().Get("mode")
	switch mode {
	case "":
		mode = string(engine.ModeShadow)
	case "rule":
		mode = ""
	case string(engine.ModeShadow), string(engine.ModeEnforce), string(engine.ModeOff):
	default:
		writeErr(w, http.StatusBadRequest, "mode must be shadow, enforce, off or rule")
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
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	file := wrapRule(src)
	if err := state.WriteFileAtomic(path, []byte(file), 0o640); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if a.PolicyStore != nil {
		if err := a.PolicyStore.Put(id, file); err != nil {
			writeErr(w, http.StatusInternalServerError, "rule saved here, not passed on to the other workers: "+err.Error())
			return
		}
	}
	if err := a.Modes.Set(id, engine.Mode(mode)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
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
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if a.PolicyStore != nil {
		if err := a.PolicyStore.Delete(id); err != nil {
			writeErr(w, http.StatusInternalServerError, "rule removed here, not on the other workers: "+err.Error())
			return
		}
	}
	_ = a.Modes.Set(id, "")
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

// ---- clients ----------------------------------------------------------------

// clientAddr reads the address in a path. Rules and the tracker get it only
// in this canonical form, however the caller wrote it.
func clientAddr(w http.ResponseWriter, r *http.Request) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil || addr.Zone() != "" {
		writeErr(w, http.StatusBadRequest, "invalid ip")
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// forgiveClient clears what a client earned: its reputation, and with it
// the place on the kernel blocklist, or its next request would put it back.
// Bans stay: they were somebody's decision, and have their own way out.
func (a *API) forgiveClient(w http.ResponseWriter, r *http.Request) {
	addr, ok := clientAddr(w, r)
	if !ok {
		return
	}
	note(r, "client", addr.String())
	if a.Edge.Blocklist != nil {
		a.Edge.Blocklist.Remove(state.KernelPrefix(addr))
	}
	a.Edge.Tracker.Forgive(addr)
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
	addr, ok := clientAddr(w, r)
	if !ok {
		return
	}
	id := "allow-client-" + strings.NewReplacer(".", "-", ":", "-").Replace(addr.String())
	src := fmt.Sprintf("id: %s\ntitle: Never touch %s\nwhen: cidr(%q).containsIP(req.ip)\naction: allow\n",
		id, addr, netip.PrefixFrom(addr, addr.BitLen()).String())
	a.storePolicy(w, r, dir, src, string(engine.ModeEnforce))
}

// dashboardActions adds what the dashboard may change to its mux.
func (a *API) dashboardActions(mux *http.ServeMux) {
	act := func(h http.HandlerFunc) http.HandlerFunc { return a.audited(a.dashboardAction(h)) }
	mux.HandleFunc("GET /api/actions", a.actions)
	mux.HandleFunc("GET /api/bypass", a.listBypass)
	mux.HandleFunc("GET /api/hosts", a.listHosts)
	mux.HandleFunc("GET /api/blocklist", a.withActions(a.getBlocklist))
	mux.HandleFunc("GET /api/policies", a.listPolicies)
	mux.HandleFunc("GET /api/sigma", func(w http.ResponseWriter, r *http.Request) {
		if a.Config().Sigma.CustomDir == "" {
			writeJSON(w, http.StatusOK, []CustomRule{}) // nothing uploaded, not an error on every refresh
			return
		}
		a.listSigma(w, r)
	})
	mux.HandleFunc("POST /api/reload", act(a.reload))
	mux.HandleFunc("POST /api/sigma/sync", act(a.syncSigma))
	mux.HandleFunc("POST /api/clients/{ip}/forgive", act(a.forgiveClient))
	mux.HandleFunc("POST /api/clients/{ip}/allow", act(a.allowClient))
	mux.HandleFunc("POST /api/bypass", act(a.setBypass))
	mux.HandleFunc("DELETE /api/bypass/{host}", act(a.removeBypass))
	mux.HandleFunc("POST /api/hosts", act(a.addHosts))
	mux.HandleFunc("DELETE /api/hosts/{name}", act(a.removeHost))
	mux.HandleFunc("POST /api/bans", act(a.addBan))
	mux.HandleFunc("DELETE /api/bans/{id}", act(a.removeBan))
	mux.HandleFunc("DELETE /api/blocklist", act(a.removeBlock))
	mux.HandleFunc("PATCH /api/rules/{id}", act(a.setRuleMode))
	mux.HandleFunc("POST /api/policies", act(a.addPolicy))
	mux.HandleFunc("DELETE /api/policies/{id}", act(a.removePolicy))
	mux.HandleFunc("POST /api/sigma", act(a.addSigma))
	mux.HandleFunc("DELETE /api/sigma/{id}", act(a.removeSigma))
}
