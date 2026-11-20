package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/logship"
)

// The routes of a host and the backends, edited on the dashboard: read as
// tempeh.yaml has them, planned (checked as tempeh would load the file,
// with the diff, the YAML and warnings), and saved as a whole, on what
// was read: a change someone made meanwhile refuses the save. A change
// that touches the host the dashboard is opened under must be confirmed
// through the new route within a minute, else it is undone.

// RoutesSource is a host's routes as tempeh.yaml has them, for the editor.
type RoutesSource struct {
	Host      string       `json:"host"`
	Routes    RouteListDoc `json:"routes"`
	Exists    bool         `json:"exists"`
	Version   string       `json:"version"`
	Protected bool         `json:"protected,omitempty"` // the dashboard is opened under it: saving asks to confirm
	ConfigFileState
}

// BackendSource is a backend as tempeh.yaml has it, and who uses it.
type BackendSource struct {
	Name    string     `json:"name"`
	Backend BackendDoc `json:"backend"`
	Exists  bool       `json:"exists"`
	Version string     `json:"version"`
	UsedBy  []string   `json:"used_by"` // hosts whose routes name it
	ConfigFileState
}

// RoutesChange is the body of PUT and POST .../plan for a host's routes.
type RoutesChange struct {
	Routes  RouteListDoc `json:"routes"`
	Version string       `json:"version"`        // what GET .../source said
	Confirm string       `json:"confirm"`        // the host, typed, for a protected one
	From    string       `json:"from,omitempty"` // the earlier version (versions) the draft was taken from
}

// BackendChange is the body of PUT and POST .../plan for a backend.
type BackendChange struct {
	Backend BackendDoc `json:"backend"`
	Version string     `json:"version"`
	Confirm string     `json:"confirm"` // its name, typed, when the dashboard's own host goes to it
	From    string     `json:"from,omitempty"`
}

// RoutingPlan is what a change would do: the diff and the file's YAML for
// it (to paste where tempeh does not write tempeh.yaml), and warnings.
type RoutingPlan struct {
	Diff     string   `json:"diff,omitempty"`
	YAML     string   `json:"yaml"`
	Warnings []string `json:"warnings"`
	Error    string   `json:"error,omitempty"` // tempeh would not load it, or the file changed
	Changed  bool     `json:"changed"`
	// Moves are the recent requests of the host the draft sends elsewhere
	// (routetry.go); none for a backend.
	Moves *Moves `json:"moves,omitempty"`
	ConfigFileState
}

// RoutesSaved is what a save did: the new version, and for a protected
// host the revert that comes unless it is confirmed.
type RoutesSaved struct {
	Version  string    `json:"version"`
	Revert   string    `json:"revert,omitempty"`   // POST api/routes/confirm/{revert} keeps the change
	RevertAt time.Time `json:"revert_at,omitzero"` // when it is undone otherwise
}

// revertAfter is how long a change to the dashboard's own host waits for the
// page to confirm it (a variable for tests).
var revertAfter = 60 * time.Second

func (a *API) routesHost(w http.ResponseWriter, r *http.Request) (string, bool) {
	host, _, err := config.CheckRoute(r.PathValue("host"), config.Route{Upstream: config.Upstreams{{URL: "http://x"}}}, config.TLSVerifyFull)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "host must be a host name or *.domain")
		return "", false
	}
	note(r, "host", host)
	return host, true
}

// fileKey is the key under path that stands for host in tempeh.yaml, as
// the file writes it; host itself when there is none.
func (a *API) fileKey(host string) string {
	if a.ConfigFile == nil {
		return host
	}
	if k := a.keyIn([]string{"routes"}, host, hostKey); k != "" {
		return k
	}
	return host
}

// storedRoutes reads a host's routes from tempeh.yaml as they are.
func (a *API) storedRoutes(host string) (RouteListDoc, bool, string, error) {
	var l RouteListDoc
	if a.ConfigFile == nil {
		return nil, false, "absent", errNoFile
	}
	found, ver, err := a.ConfigFile.Get([]string{"routes", a.fileKey(host)}, &l)
	return l, found, ver, err
}

func (a *API) storedBackend(name string) (BackendDoc, bool, string, error) {
	var b BackendDoc
	if a.ConfigFile == nil {
		return b, false, "absent", errNoFile
	}
	found, ver, err := a.ConfigFile.Get([]string{"backends", name}, &b)
	return b, found, ver, err
}

func (a *API) routesSource(w http.ResponseWriter, r *http.Request) {
	host, ok := a.routesHost(w, r)
	if !ok {
		return
	}
	l, found, ver, err := a.storedRoutes(host)
	if err != nil && !errors.Is(err, errNoFile) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	src := RoutesSource{Host: host, Routes: shownRoutes(l), Exists: found, Version: ver, Protected: a.protected(r, host),
		ConfigFileState: a.configFileState()}
	if src.Routes == nil {
		src.Routes = RouteListDoc{}
	}
	writeJSON(w, http.StatusOK, src)
}

var errNoFile = errors.New("tempeh runs without a config file")

func (a *API) backendSource(w http.ResponseWriter, r *http.Request) {
	name, ok := backendNameOf(w, r)
	if !ok {
		return
	}
	b, found, ver, err := a.storedBackend(name)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	b.Upstream = shownUpstream(b.Upstream)
	writeJSON(w, http.StatusOK, BackendSource{Name: name, Backend: b, Exists: found, Version: ver, UsedBy: a.usedBy(name),
		ConfigFileState: a.configFileState()})
}

func backendNameOf(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	note(r, "backend", name)
	if !config.BackendNameOK(name) {
		writeErr(w, http.StatusBadRequest, "a backend's name: lowercase letters, digits, '.', '_' and '-', up to 63")
		return "", false
	}
	return name, true
}

// usedBy are the hosts whose routes name the backend, sorted.
func (a *API) usedBy(name string) []string {
	out := []string{}
	for host, list := range a.Config().Routes {
		for _, rt := range list {
			if rt.Backend == name {
				out = append(out, host)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// shownRoutes are routes as the dashboard shows them: URLs without their
// user, password and query (Secret).
func shownRoutes(l RouteListDoc) RouteListDoc {
	out := make(RouteListDoc, len(l))
	for i, rt := range l {
		rt.Upstream = shownUpstream(rt.Upstream)
		out[i] = rt
	}
	return out
}

func shownUpstream(u UpstreamDoc) UpstreamDoc {
	if u == nil {
		return nil
	}
	out := make(UpstreamDoc, len(u))
	for i, ad := range u {
		if shown := redactURL(ad.URL); shown != ad.URL {
			ad.URL, ad.Secret = shown, secretToken(ad.URL)
		}
		out[i] = ad
	}
	return out
}

// secretKey keys the tokens that stand for an address's URL on the page.
var secretKey = func() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}()

// secretToken names one URL with what it carries, without showing it:
// sent back, it picks that very address of the entry, no other.
func secretToken(raw string) string {
	m := hmac.New(sha256.New, secretKey)
	m.Write([]byte(raw))
	return hex.EncodeToString(m.Sum(nil)[:12])
}

// restoreSecrets puts back the file's URL for an address sent back as it
// was shown, by its token, from the addresses this entry of tempeh.yaml
// has now (never another's). One whose token matches none is refused:
// its secret is not known here.
func restoreSecrets(u UpstreamDoc, stored UpstreamDoc) (UpstreamDoc, error) {
	out := make(UpstreamDoc, len(u))
	for i, ad := range u {
		if ad.Secret != "" {
			found := false
			for _, sa := range stored {
				if secretToken(sa.URL) == ad.Secret && redactURL(sa.URL) == ad.URL {
					ad.URL, found = sa.URL, true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("upstream %s: give its URL again, with what it carries", ad.URL)
			}
		}
		ad.Secret = ""
		out[i] = ad
	}
	return out, nil
}

// destination is where an upstream's connections go: its addresses, the
// health check's port and host, the Host and the name asked in the
// handshake. The file's guarded flag holds only while all of it does.
type destination struct {
	urls       string
	port       int
	checkHost  string
	host       string
	sniFromHst bool
}

func destinationOf(up UpstreamDoc, h *HealthDoc, host string, sni bool) destination {
	d := destination{host: host, sniFromHst: sni}
	for _, a := range up {
		d.urls += a.URL + "\n"
	}
	if h != nil {
		d.port, d.checkHost = h.Port, h.Host
	}
	return d
}

// prepareRoutes makes the routes as they are written: secrets back, the
// methods in capitals and once each, conditions on one line of plain
// text where they were, names unique, and guarded on every route whose
// addresses are not exactly those it had in tempeh.yaml. It checks every
// address of a guarded route as the edge will.
func (a *API) prepareRoutes(r *http.Request, l RouteListDoc, stored RouteListDoc, earlier UpstreamDoc) (RouteListDoc, error) {
	if len(l) == 0 {
		return nil, errors.New("routes: at least one; remove the host's routes to have none")
	}
	if len(l) > config.MaxRoutesPerHost {
		return nil, fmt.Errorf("routes: at most %d for a host", config.MaxRoutesPerHost)
	}
	var known UpstreamDoc // this host's addresses in the file: where a secret may come from
	for _, s := range stored {
		known = append(known, s.Upstream...)
	}
	known = append(known, earlier...) // and the version the draft was taken from
	names := map[string]bool{}
	out := make(RouteListDoc, len(l))
	for i, rt := range l {
		at := fmt.Sprintf("route %d", i+1)
		if rt.Name != "" {
			if names[rt.Name] {
				return nil, fmt.Errorf("%s: the name %q is taken by another route of the host", at, rt.Name)
			}
			names[rt.Name] = true
		}
		var methods []string
		for _, m := range rt.Methods {
			m = strings.ToUpper(strings.TrimSpace(m))
			if m != "" && !slices.Contains(methods, m) {
				methods = append(methods, m)
			}
		}
		rt.Methods = methods
		rt.When = strings.TrimSpace(rt.When)
		if len(rt.When) > 2048 || strings.ContainsFunc(rt.When, func(c rune) bool { return c != '\n' && c != '\t' && unicode.IsControl(c) }) {
			return nil, fmt.Errorf("%s: when: plain text, 2048 bytes at most", at)
		}
		if rt.Backend != "" {
			rt.Guarded = false // the backend's
		} else if len(rt.Upstream) > 0 {
			up, err := restoreSecrets(rt.Upstream, known)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", at, err)
			}
			rt.Upstream = up
			// The file's flag where everything a connection goes by is the
			// file's; guarded for any other, and never taken off from here.
			rt.Guarded = true
			to := destinationOf(up, rt.Health, rt.Host, rt.SNIFromHost)
			for _, s := range stored {
				if s.Backend == "" && !s.Guarded && destinationOf(s.Upstream, s.Health, s.Host, s.SNIFromHost) == to {
					rt.Guarded = false
				}
			}
			if rt.Guarded {
				if err := a.checkAddresses(r, up); err != nil {
					return nil, fmt.Errorf("%s: %w", at, err)
				}
			}
		}
		out[i] = rt
	}
	return out, nil
}

// checkAddresses refuses an address a guarded upstream may not reach, as
// refusedUpstream does for the quick route form.
func (a *API) checkAddresses(r *http.Request, up UpstreamDoc) error {
	allow := a.Config().UpstreamAllowed()
	for _, ad := range up {
		u, err := url.Parse(ad.URL)
		if err != nil || u.Host == "" {
			return fmt.Errorf("upstream %q: an http:// or https:// address", redactURL(ad.URL))
		}
		if why := refusedUpstream(r.Context(), u, allow); why != "" {
			return fmt.Errorf("upstream: %s", why)
		}
	}
	return nil
}

func (a *API) prepareBackend(r *http.Request, b BackendDoc, stored BackendDoc, found bool, earlier UpstreamDoc) (BackendDoc, error) {
	up, err := restoreSecrets(b.Upstream, append(slices.Clone(stored.Upstream), earlier...))
	if err != nil {
		return b, err
	}
	b.Upstream = up
	b.Guarded = !(found && !stored.Guarded &&
		destinationOf(stored.Upstream, stored.Health, stored.Host, stored.SNIFromHost) == destinationOf(up, b.Health, b.Host, b.SNIFromHost))
	if b.Guarded {
		if err := a.checkAddresses(r, up); err != nil {
			return b, err
		}
	}
	return b, nil
}

// routesOps are the changes a host's new routes make: the routes, on the
// version read, and the host served when hosts lists names.
func (a *API) routesOps(host string, l RouteListDoc, version string) []ConfigOp {
	ops := []ConfigOp{{Set: []string{"routes", host}, Value: l, Shape: ShapeRoutes, KeyHost: true, Expect: version}}
	if a.Edge.HostsListed() && !a.Edge.Serves(strings.TrimPrefix(host, "*.")) && !strings.HasPrefix(host, "*.") {
		ops = append(ops, ConfigOp{Append: []string{"hosts"}, Item: host, Host: host})
	}
	return ops
}

func (a *API) planRoutes(w http.ResponseWriter, r *http.Request) {
	host, ok := a.routesHost(w, r)
	if !ok {
		return
	}
	var req RoutesChange
	if !decodeBody(w, r, &req) {
		return
	}
	stored, _, _, _ := a.storedRoutes(host)
	l, err := a.prepareRoutes(r, req.Routes, stored, a.earlierRoutes(host, req.From))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p := RoutingPlan{YAML: yamlOf("routes", host, l), Warnings: lintRoutes(host, l, a.Config()), ConfigFileState: a.configFileState()}
	a.plan(&p, a.routesOps(host, l, req.Version))
	p.Moves = a.moves(host, draftList(l))
	writeJSON(w, http.StatusOK, p)
}

func (a *API) planBackend(w http.ResponseWriter, r *http.Request) {
	name, ok := backendNameOf(w, r)
	if !ok {
		return
	}
	var req BackendChange
	if !decodeBody(w, r, &req) {
		return
	}
	stored, found, _, _ := a.storedBackend(name)
	b, err := a.prepareBackend(r, req.Backend, stored, found, a.earlierBackend(name, req.From))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p := RoutingPlan{YAML: yamlOf("backends", name, b), Warnings: []string{}, ConfigFileState: a.configFileState()}
	if len(a.usedBy(name)) == 0 {
		p.Warnings = append(p.Warnings, "no route names this backend: it takes no requests, and its addresses are not checked")
	}
	a.plan(&p, []ConfigOp{{Set: []string{"backends", name}, Value: b, Shape: ShapeBackend, Expect: req.Version}})
	writeJSON(w, http.StatusOK, p)
}

// plan fills in what the changes would do to tempeh.yaml.
func (a *API) plan(p *RoutingPlan, ops []ConfigOp) {
	if a.ConfigFile == nil {
		p.Error = "tempeh runs without a config file"
		return
	}
	changes, err := a.changes(copyOps(ops))
	if err == nil {
		var res confedit.Result
		res, _, err = a.ConfigFile.Plan(changes...)
		p.Diff, p.Changed = redactSecrets(res.Diff), res.Changed
	}
	if err != nil {
		p.Error = redactSecrets(err.Error()) // what would not load may quote a URL
	}
	if strings.Contains(p.YAML, "…") {
		p.Warnings = append(p.Warnings, "… in the YAML stands for a password, token or query a URL has in tempeh.yaml: pasting by hand, keep those lines from the file")
	}
}

// yamlOf is the YAML of one entry under section, to paste into tempeh.yaml.
func yamlOf(section, key string, v any) string {
	var b strings.Builder
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2) // as tempeh.yaml is written
	if err := enc.Encode(map[string]any{section: map[string]any{key: v}}); err != nil {
		return ""
	}
	_ = enc.Close()
	return redactSecrets(b.String())
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

func (a *API) saveRoutes(w http.ResponseWriter, r *http.Request) {
	host, ok := a.routesHost(w, r)
	if !ok {
		return
	}
	var req RoutesChange
	if !decodeBody(w, r, &req) {
		return
	}
	stored, found, _, err := a.storedRoutes(host)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	l, err := a.prepareRoutes(r, req.Routes, stored, a.earlierRoutes(host, req.From))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	note(r, "routes", len(l))
	protected := a.protected(r, host)
	if protected && !strings.EqualFold(strings.TrimSpace(req.Confirm), host) {
		writeJSON(w, http.StatusPreconditionRequired, map[string]any{"error": "the dashboard is opened under " + host +
			": type the host to confirm; the change is undone unless the page confirms it through the new route within a minute", "confirm": host})
		return
	}
	ops := a.routesOps(host, l, req.Version)
	res, ok := a.writeRoutes(w, r, ops, "routes", host)
	if !ok {
		return
	}
	saved := RoutesSaved{Version: firstVersion(res)}
	if protected {
		// Back to what was there, on what this save left (read under the
		// file's lock): never over a later edit. The host it made served
		// goes again too.
		back := ConfigOp{Set: []string{"routes", host}, Value: stored, Shape: ShapeRoutes, KeyHost: true, Expect: saved.Version}
		if !found {
			back = ConfigOp{Delete: []string{"routes", host}, KeyHost: true, Expect: saved.Version}
		}
		undo := []ConfigOp{back}
		if len(ops) > 1 {
			undo = append(undo, ConfigOp{Remove: []string{"hosts"}, Host: host})
		}
		saved.Revert, saved.RevertAt = a.reverts.start(a, undo, "routes of "+host, a.actor(r))
		note(r, "revert", saved.Revert)
	}
	writeJSON(w, http.StatusOK, saved)
}

func firstVersion(res confedit.Result) string {
	if len(res.Versions) > 0 {
		return res.Versions[0]
	}
	return ""
}

func (a *API) saveBackend(w http.ResponseWriter, r *http.Request) {
	name, ok := backendNameOf(w, r)
	if !ok {
		return
	}
	var req BackendChange
	if !decodeBody(w, r, &req) {
		return
	}
	stored, found, _, err := a.storedBackend(name)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	b, err := a.prepareBackend(r, req.Backend, stored, found, a.earlierBackend(name, req.From))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A backend the dashboard's own host goes to is that host's change.
	protected := ""
	for _, host := range a.usedBy(name) {
		if a.protected(r, host) {
			protected = host
		}
	}
	if protected != "" && !strings.EqualFold(strings.TrimSpace(req.Confirm), name) {
		writeJSON(w, http.StatusPreconditionRequired, map[string]any{"error": "the dashboard is opened under " + protected + ", whose routes name " + name +
			": type the backend's name to confirm; the change is undone unless the page confirms it through the new route within a minute", "confirm": name})
		return
	}
	res, ok := a.writeRoutes(w, r, []ConfigOp{{Set: []string{"backends", name}, Value: b, Shape: ShapeBackend, Expect: req.Version}}, "backends", name)
	if !ok {
		return
	}
	saved := RoutesSaved{Version: firstVersion(res)}
	if protected != "" && found {
		undo := []ConfigOp{{Set: []string{"backends", name}, Value: stored, Shape: ShapeBackend, Expect: saved.Version}}
		saved.Revert, saved.RevertAt = a.reverts.start(a, undo, "backend "+name, a.actor(r))
		note(r, "revert", saved.Revert)
	}
	writeJSON(w, http.StatusOK, saved)
}

func (a *API) removeBackend(w http.ResponseWriter, r *http.Request) {
	name, ok := backendNameOf(w, r)
	if !ok {
		return
	}
	if used := a.usedBy(name); len(used) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "routes of " + strings.Join(used, ", ") + " name " + name + ": point them elsewhere first", "used_by": used})
		return
	}
	if _, ok := a.writeRoutes(w, r, []ConfigOp{{Delete: []string{"backends", name}, Expect: r.URL.Query().Get("version")}}, "backends", name); !ok {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeRoutes makes the changes in tempeh.yaml; where tempeh does not
// write it, it answers with the YAML to paste there.
func (a *API) writeRoutes(w http.ResponseWriter, r *http.Request, ops []ConfigOp, section, key string) (confedit.Result, bool) {
	if st := a.configFileState(); !st.Writes {
		body := map[string]any{"error": "tempeh.yaml is not written here (" + st.Why + "): paste this into it, then reload"}
		if len(ops) > 0 && ops[0].Set != nil {
			body["yaml"] = yamlOf(section, key, ops[0].Value)
		}
		code := http.StatusConflict
		if st.Policy == "on" {
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, body)
		return confedit.Result{}, false
	}
	return a.inFileResult(w, r, ops...)
}

// protected reports whether the dashboard is opened under a name the
// host's routes cover: dashboard.hosts, or the Host of this request.
func (a *API) protected(r *http.Request, key string) bool {
	names := slices.Clone(a.Config().Dashboard.Hosts)
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		names = append(names, h)
	} else {
		names = append(names, r.Host)
	}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n == "" {
			continue
		}
		if n == key || strings.HasPrefix(key, "*.") && strings.HasSuffix(n, key[1:]) {
			return true
		}
	}
	return false
}

// lintRoutes are warnings on a host's routes that tempeh would load but
// that are likely not meant: a route never reached, requests no route
// takes, a sticky cookie that moves with the route's place.
func lintRoutes(host string, l RouteListDoc, cfg *config.Config) []string {
	out := []string{}
	all := func(rt RouteDoc) bool { return rt.Path == "" || rt.Path == "/" } // every path
	catchAll := -1
	seen := map[string]int{}
	for i, rt := range l {
		if catchAll >= 0 {
			out = append(out, fmt.Sprintf("route %d is never reached: route %d takes every request before it", i+1, catchAll+1))
			continue
		}
		if all(rt) && len(rt.Methods) == 0 && rt.When == "" {
			catchAll = i
		}
		if rt.When == "" {
			k := rt.Path + " " + strings.Join(rt.Methods, ",")
			if j, ok := seen[k]; ok {
				out = append(out, fmt.Sprintf("route %d is never reached: route %d takes the same path and methods before it", i+1, j+1))
			} else {
				seen[k] = i
			}
		}
		if rt.Backend != "" && cfg != nil {
			if _, ok := cfg.Backends[rt.Backend]; !ok {
				out = append(out, fmt.Sprintf("route %d names backend %q, which is not in backends yet", i+1, rt.Backend))
			}
		}
		if rt.Backend == "" && rt.Balance != nil && rt.Balance.Sticky == "cookie" && rt.Balance.Cookie == "" && rt.Name == "" {
			out = append(out, fmt.Sprintf("route %d keeps visitors by a cookie named after its place: give it a name, and moving routes keeps them", i+1))
		}
	}
	if catchAll < 0 {
		out = append(out, "no route takes every request: those none takes are answered 404")
	}
	if strings.HasPrefix(host, "*.") {
		out = append(out, host+" covers the subdomains of "+host[2:]+", not "+host[2:]+" itself")
	}
	return out
}

// reverts are changes to what the dashboard's own host goes to, undone
// unless the page confirms them through the new route in time. The worker
// that saved keeps the timer; a confirmation may reach any worker, and is
// left where all of them look (Redis with cluster.redis, and the config
// history folder on the data volume).
type reverts struct {
	mu sync.Mutex
	m  map[string]*time.Timer
}

// start schedules ops (each on the version the change left, so it never
// undoes a later edit), unless the page confirms in time.
func (rv *reverts) start(a *API, ops []ConfigOp, what, by string) (string, time.Time) {
	b := make([]byte, 9)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	at := time.Now().Add(revertAfter)
	rv.mu.Lock()
	defer rv.mu.Unlock()
	if rv.m == nil {
		rv.m = map[string]*time.Timer{}
	}
	rv.m[id] = time.AfterFunc(revertAfter, func() {
		rv.mu.Lock()
		_, live := rv.m[id]
		delete(rv.m, id)
		rv.mu.Unlock()
		if live && !a.confirmedElsewhere(id) {
			a.revert(ops, what, by)
		}
	})
	return id, at
}

// confirm keeps the change if this worker made it.
func (rv *reverts) confirm(id string) bool {
	rv.mu.Lock()
	defer rv.mu.Unlock()
	t, ok := rv.m[id]
	if ok {
		t.Stop()
		delete(rv.m, id)
	}
	return ok
}

var revertID = regexp.MustCompile(`^[0-9a-f]{18}$`)

func (a *API) confirmRoutes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "revert", id)
	if !revertID.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "not a change's confirmation")
		return
	}
	if !a.reverts.confirm(id) {
		// Another worker made the change: leave the confirmation for it.
		a.markConfirmed(r.Context(), id)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) confirmedFile(id string) string {
	if a.ConfigFile == nil || a.ConfigFile.History == "" {
		return ""
	}
	return filepath.Join(a.ConfigFile.History, ".confirmed-"+id)
}

func (a *API) markConfirmed(ctx context.Context, id string) {
	if a.Shared != nil {
		_ = a.Shared.PutFor(ctx, "routing:confirmed:"+id, "1", 10*time.Minute)
	}
	if f := a.confirmedFile(id); f != "" {
		_ = os.MkdirAll(filepath.Dir(f), 0o750)
		_ = os.WriteFile(f, []byte(time.Now().UTC().Format(time.RFC3339)), 0o640)
	}
}

func (a *API) confirmedElsewhere(id string) bool {
	if a.Shared != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if v, err := a.Shared.Get(ctx, "routing:confirmed:"+id); err == nil && v != "" {
			return true
		}
	}
	if f := a.confirmedFile(id); f != "" {
		if _, err := os.Stat(f); err == nil {
			_ = os.Remove(f)
			return true
		}
	}
	return false
}

// revert makes ops, if the file still holds what the change wrote, and
// passes them on and logs it.
func (a *API) revert(ops []ConfigOp, what, by string) {
	log := a.auditLog().With(logship.StreamKey, logship.StreamAudit, "what", what, "actor", "tempeh", "for", by)
	changes, err := a.changes(copyOps(ops))
	var res confedit.Result
	if err == nil {
		res, err = a.ConfigFile.Apply(changes...)
	}
	if err != nil {
		log.Warn("change not confirmed, and not undone", "outcome", "failure", "err", redactSecrets(err.Error()))
		return
	}
	if a.ShareConfig != nil {
		a.ShareConfig(ops)
	}
	if res.Changed {
		if _, err := a.Reload(); err != nil {
			log.Warn("change undone in tempeh.yaml, not reloaded", "outcome", "failure", "config_diff", redactSecrets(res.Diff), "err", redactSecrets(err.Error()))
			return
		}
	}
	log.Info("change not confirmed in time: undone", "outcome", "success", "config_diff", redactSecrets(res.Diff))
}
