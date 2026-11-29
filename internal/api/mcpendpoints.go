package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/mcp"
	"github.com/0x3e4/tempeh/internal/onion"

	"gopkg.in/yaml.v3"
)

// The MCP servers behind tempeh (mcp.endpoints) as the dashboard shows and
// changes them. They are settings of tempeh.yaml only: a change goes into
// the file, or is refused when tempeh does not write it. An endpoint takes
// its path out of the browser checks (challenges, attack mode), so only
// admins change them, on hosts tempeh serves, never a whole host (path /),
// and a new one starts in shadow: it records what it would refuse until an
// admin turns it to enforce.

// mcpEndpointsPath is where tempeh.yaml lists them.
var mcpEndpointsPath = []string{"mcp", "endpoints"}

// MCPEndpointDoc is an MCP endpoint as tempeh.yaml writes it: only what is
// set, so a change writes no defaults into the file. OAuthPaths is a
// pointer: an empty list (no OAuth paths) is not the default (the metadata
// documents).
type MCPEndpointDoc struct {
	Name             string       `yaml:"name,omitempty" json:"name,omitempty"`
	Host             string       `yaml:"host" json:"host"`
	Path             string       `yaml:"path" json:"path"`
	Mode             string       `yaml:"mode,omitempty" json:"mode,omitempty"`
	Auth             string       `yaml:"auth,omitempty" json:"auth,omitempty"`
	ResourceMetadata string       `yaml:"resource_metadata,omitempty" json:"resource_metadata,omitempty"`
	Clients          []string     `yaml:"clients,omitempty" json:"clients,omitempty"`
	Origins          []string     `yaml:"origins,omitempty" json:"origins,omitempty"`
	Methods          []string     `yaml:"methods,omitempty" json:"methods,omitempty"`
	Tools            *MCPToolsDoc `yaml:"tools,omitempty" json:"tools,omitempty"`
	MaxBody          string       `yaml:"max_body,omitempty" json:"max_body,omitempty"`
	Rate             int          `yaml:"rate,omitempty" json:"rate,omitempty"`
	OAuthPaths       *[]string    `yaml:"oauth_paths,omitempty" json:"oauth_paths,omitempty"`
}

// MCPToolsDoc filters tools/call by tool name.
type MCPToolsDoc struct {
	Allow []string `yaml:"allow,omitempty" json:"allow,omitempty"`
	Deny  []string `yaml:"deny,omitempty" json:"deny,omitempty"`
}

// MCPEndpointView is an endpoint as it is in effect, defaults filled in.
type MCPEndpointView struct {
	Name             string   `json:"name"`
	Host             string   `json:"host"`
	Path             string   `json:"path"`
	Mode             string   `json:"mode"`
	Auth             string   `json:"auth"`
	ResourceMetadata string   `json:"resource_metadata,omitempty"`
	Clients          []string `json:"clients,omitempty"`
	Origins          []string `json:"origins,omitempty"`
	Methods          []string `json:"methods,omitempty"`
	ToolsAllow       []string `json:"tools_allow,omitempty"`
	ToolsDeny        []string `json:"tools_deny,omitempty"`
	MaxBody          int64    `json:"max_body"`
	Rate             int      `json:"rate,omitempty"`
	OAuthPaths       []string `json:"oauth_paths"`
}

// MCPEndpointsFile is mcp.endpoints as tempeh.yaml holds it now: what an
// editor changes, and the version it sends back with the change.
type MCPEndpointsFile struct {
	Version   string           `json:"version"`
	Endpoints []MCPEndpointDoc `json:"endpoints"`
	// Pending: the file holds other endpoints than those in effect (changed
	// by hand, not reloaded yet).
	Pending bool `json:"pending,omitempty"`
}

// MCPServerView is tempeh's own MCP server (dashboard.mcp), read only:
// its address and listener need a restart, and who may allow clients is
// not a setting to change from a page those clients' people can open.
type MCPServerView struct {
	Enabled      bool     `json:"enabled"`
	URL          string   `json:"url,omitempty"`
	Write        bool     `json:"write,omitempty"`
	Clients      []string `json:"clients,omitempty"`
	Registration bool     `json:"registration,omitempty"`
	AllowFrom    []string `json:"allow_from,omitempty"`
	// In seconds; IdleTTL 0: an unused grant does not end early.
	AccessTTL int64 `json:"access_ttl,omitempty"`
	GrantTTL  int64 `json:"grant_ttl,omitempty"`
	IdleTTL   int64 `json:"idle_ttl,omitempty"`
}

// MCPEndpointsReport is the answer of GET /v1/mcp/endpoints.
type MCPEndpointsReport struct {
	Endpoints []MCPEndpointView `json:"endpoints"`
	File      *MCPEndpointsFile `json:"file,omitempty"`
	Config    ConfigFileState   `json:"config"` // whether changes can be written, and why not
	Server    MCPServerView     `json:"server"`
}

// MCPEndpointRequest is the body of POST /v1/mcp/endpoints and PUT
// /v1/mcp/endpoints/{name}: the endpoint, and for a change the version of
// the list it was made on (MCPEndpointsFile.Version).
type MCPEndpointRequest struct {
	Endpoint MCPEndpointDoc `json:"endpoint"`
	Version  string         `json:"version"`
}

func viewOf(e mcp.Endpoint) MCPEndpointView {
	return MCPEndpointView{Name: e.Name, Host: e.Host, Path: e.Path, Mode: e.Mode, Auth: e.Auth,
		ResourceMetadata: e.ResourceMetadata, Clients: e.Clients, Origins: e.Origins, Methods: e.Methods,
		ToolsAllow: e.Tools.Allow, ToolsDeny: e.Tools.Deny, MaxBody: int64(e.MaxBody), Rate: e.Rate,
		OAuthPaths: e.OAuthPaths}
}

// fileEndpoints reads mcp.endpoints from tempeh.yaml, with its version.
func (a *API) fileEndpoints() (*MCPEndpointsFile, error) {
	if a.ConfigFile == nil {
		return nil, nil
	}
	var docs []MCPEndpointDoc
	_, version, err := a.ConfigFile.Get(mcpEndpointsPath, &docs)
	if err != nil {
		return nil, err
	}
	if docs == nil {
		docs = []MCPEndpointDoc{}
	}
	return &MCPEndpointsFile{Version: version, Endpoints: docs}, nil
}

// prepared is docs as tempeh would load them, defaults filled in.
func prepared(docs []MCPEndpointDoc) ([]mcp.Endpoint, error) {
	b, err := yaml.Marshal(docs)
	if err != nil {
		return nil, err
	}
	var eps []mcp.Endpoint
	if err := yaml.Unmarshal(b, &eps); err != nil {
		return nil, err
	}
	return eps, mcp.Prepare(eps)
}

func (a *API) listMCPEndpoints(w http.ResponseWriter, _ *http.Request) {
	cfg := a.Config()
	rep := MCPEndpointsReport{Endpoints: []MCPEndpointView{}, Config: a.configFileState()}
	for _, e := range cfg.MCP.Endpoints {
		rep.Endpoints = append(rep.Endpoints, viewOf(e))
	}
	if f, err := a.fileEndpoints(); err == nil && f != nil {
		eps, err := prepared(f.Endpoints)
		f.Pending = err != nil || len(eps) != len(rep.Endpoints)
		for i := 0; !f.Pending && i < len(eps); i++ {
			x, _ := json.Marshal(viewOf(eps[i]))
			y, _ := json.Marshal(rep.Endpoints[i])
			f.Pending = string(x) != string(y)
		}
		rep.File = f
	}
	if m := cfg.Dashboard.MCP; m.Enabled() {
		rep.Server = MCPServerView{Enabled: true, URL: m.URL, Write: m.Write, Clients: m.Clients,
			Registration: m.Registration, AllowFrom: m.AllowFrom,
			AccessTTL: int64(m.AccessTTL.Seconds()), GrantTTL: int64(m.GrantTTL.Seconds()), IdleTTL: int64(m.IdleTTL.Seconds())}
	}
	writeJSON(w, http.StatusOK, rep)
}

// sameEndpoint matches the item of mcp.endpoints that is the endpoint
// named n: by its name, or, for one without, by the name tempeh gives it
// (its host and path).
func sameEndpoint(n string) func(*yaml.Node) bool { return sameNamed(n, defaultEndpointName) }

// sameNamed matches the item of a list of named entries with a host and a
// path (mcp.endpoints, openapi.apis) that is named n: by its name, or for
// one without, by the name tempeh gives it from its host and path (dflt).
func sameNamed(n string, dflt func(host, p string) string) func(*yaml.Node) bool {
	return func(item *yaml.Node) bool {
		if item.Kind != yaml.MappingNode {
			return false
		}
		var name, host, p string
		for i := 0; i+1 < len(item.Content); i += 2 {
			v := item.Content[i+1]
			if v.Kind != yaml.ScalarNode {
				continue
			}
			switch item.Content[i].Value {
			case "name":
				name = v.Value
			case "host":
				host = v.Value
			case "path":
				p = v.Value
			}
		}
		if name != "" {
			return name == n
		}
		return dflt(host, p) == n
	}
}

// endpointsNamed counts the endpoints of the file named n, as sameEndpoint
// finds them.
func endpointsNamed(docs []MCPEndpointDoc, n string) int {
	c := 0
	for _, d := range docs {
		if d.Name == n || d.Name == "" && defaultEndpointName(d.Host, d.Path) == n {
			c++
		}
	}
	return c
}

// defaultEndpointName is the name mcp.Prepare gives an endpoint without one.
func defaultEndpointName(host, p string) string {
	return strings.ToLower(strings.TrimSuffix(host, ".")) + p
}

var (
	endpointName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$`)
	// What a method or tool glob may hold: what MCP names them with, and
	// the * and ? of a glob.
	mcpGlob = regexp.MustCompile(`^[A-Za-z0-9_.:/*?-]{1,128}$`)
)

// checkEndpoint checks an endpoint as the dashboard writes it, and puts it
// in the form the file gets. The checks tempeh makes when it loads the file
// (mcp.Prepare) run on the result too; these are the ones a page should
// not leave to them, and those that keep a whole host in its browser
// checks. old is the name of the endpoint being changed ("" for a new one).
func (a *API) checkEndpoint(d *MCPEndpointDoc, old string) error {
	host, ok := config.HostPattern(d.Host)
	if !ok || strings.Contains(host, ":") {
		return errors.New("host: a host name, like mcp.example.com, or *.example.com for its subdomains")
	}
	d.Host = host
	if !a.Edge.Serves(host) {
		return fmt.Errorf("host: tempeh does not serve %s; add it to the hosts first", host)
	}
	if !strings.HasPrefix(d.Path, "/") || path.Clean(d.Path) != d.Path || strings.ContainsAny(d.Path, "?[\\;") {
		return errors.New("path: a clean absolute path, like /mcp")
	}
	literal := false
	for _, s := range strings.Split(strings.TrimPrefix(d.Path, "/"), "/") {
		if strings.Contains(s, "*") && s != "*" {
			return errors.New("path: a * stands for one whole segment, like /servers/*/mcp")
		}
		literal = literal || s != "" && s != "*"
	}
	if !literal {
		// /, or /* and the like: the whole host would be the MCP server's,
		// out of the browser checks. Written by hand, it stays possible.
		return errors.New("path: an MCP endpoint takes its path out of the browser checks, so not a whole host: name the endpoint's path, like /mcp")
	}
	defaultName := defaultEndpointName(host, d.Path)
	if d.Name == defaultName {
		d.Name = "" // the name it has anyway
	}
	if d.Name != "" && !endpointName.MatchString(d.Name) {
		return errors.New("name: up to 64 letters, digits and . _ / -")
	}
	name := d.Name
	if name == "" {
		name = defaultName
	}
	for _, e := range a.Config().MCP.Endpoints {
		if e.Name == name && name != old {
			return fmt.Errorf("name: there is an MCP endpoint named %s already", name)
		}
	}
	switch d.Mode {
	case "", "enforce", "shadow":
	default:
		return errors.New("mode: enforce or shadow")
	}
	switch d.Auth {
	case "bearer":
		d.Auth = "" // the default
	case "", "upstream":
	default:
		return errors.New("auth: bearer or upstream")
	}
	if d.ResourceMetadata != "" {
		u, err := url.Parse(d.ResourceMetadata)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || len(d.ResourceMetadata) > 512 {
			return errors.New("resource_metadata: the https address of the protected resource metadata")
		}
	}
	lists := map[string][]string{"clients": d.Clients, "origins": d.Origins, "methods": d.Methods}
	if d.Tools != nil {
		lists["tools.allow"], lists["tools.deny"] = d.Tools.Allow, d.Tools.Deny
	}
	if d.OAuthPaths != nil {
		lists["oauth_paths"] = *d.OAuthPaths
	}
	for k, l := range lists {
		if len(l) > 100 {
			return fmt.Errorf("%s: at most 100", k)
		}
	}
	for i, c := range d.Clients {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			a, aerr := netip.ParseAddr(c)
			if aerr != nil || a.Zone() != "" {
				return fmt.Errorf("clients: %q is no address or network", c)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		d.Clients[i] = p.Masked().String()
		if p.Bits() == p.Addr().BitLen() {
			d.Clients[i] = p.Addr().String()
		}
	}
	for i, o := range d.Origins {
		u, err := url.Parse(o)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil ||
			u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("origins: %q is not an origin, like https://claude.ai", o)
		}
		d.Origins[i] = strings.ToLower(u.Scheme + "://" + u.Host)
	}
	globs := slices.Clone(d.Methods)
	if d.Tools != nil {
		globs = slices.Concat(globs, d.Tools.Allow, d.Tools.Deny)
		if len(d.Tools.Allow)+len(d.Tools.Deny) == 0 {
			d.Tools = nil
		}
	}
	for _, g := range globs {
		if _, err := path.Match(g, ""); err != nil || !mcpGlob.MatchString(g) {
			return fmt.Errorf("%q: a method or tool name, or a glob of them like tools/* or delete_*", g)
		}
	}
	if d.OAuthPaths != nil {
		for _, o := range *d.OAuthPaths {
			if !strings.HasPrefix(o, "/") || path.Clean(o) != o || strings.ContainsAny(o, "?[\\;") {
				return fmt.Errorf("oauth_paths: %q is not a clean absolute path", o)
			}
		}
		if slices.Equal(*d.OAuthPaths, mcp.DefaultOAuthPaths) {
			d.OAuthPaths = nil
		}
	}
	if d.Rate < 0 || d.Rate > 100000 {
		return errors.New("rate: messages per minute per session, 0 for no limit")
	}
	if d.MaxBody != "" {
		eps, err := prepared([]MCPEndpointDoc{{Host: "x.example", Path: "/x", MaxBody: d.MaxBody}})
		if err != nil || eps[0].MaxBody <= 0 || eps[0].MaxBody > 16<<20 {
			return errors.New("max_body: a size up to 16M, like 256K")
		}
		if eps[0].MaxBody == 256<<10 {
			d.MaxBody = ""
		}
	}
	return nil
}

// mcpChange decodes and checks the body of an add or a change.
func (a *API) mcpChange(w http.ResponseWriter, r *http.Request, old string) (MCPEndpointRequest, bool) {
	var req MCPEndpointRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return req, false
	}
	if err := a.checkEndpoint(&req.Endpoint, old); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return req, false
	}
	return req, true
}

// mcpToFile answers for a change tempeh cannot write: MCP endpoints are
// settings of tempeh.yaml only.
func (a *API) mcpToFile(w http.ResponseWriter) bool {
	if st := a.configFileState(); !st.Writes {
		writeErr(w, http.StatusConflict, "MCP endpoints are settings of tempeh.yaml, which tempeh does not write ("+st.Why+"): change them there")
		return false
	}
	return true
}

// addMCPEndpoint adds an endpoint at the end of mcp.endpoints, in shadow:
// turning it to enforce is a change of its own, once what it would refuse
// looks right.
func (a *API) addMCPEndpoint(w http.ResponseWriter, r *http.Request) {
	req, ok := a.mcpChange(w, r, "")
	if !ok || !a.mcpToFile(w) {
		return
	}
	d := req.Endpoint
	d.Mode = "shadow"
	name := d.Name
	if name == "" {
		name = defaultEndpointName(d.Host, d.Path)
	}
	note(r, "mcp_endpoint", name, "host", d.Host, "path", d.Path)
	// One the file holds and is not in effect yet (written by hand) would
	// make the append a no-op: say so instead.
	f, err := a.fileEndpoints()
	if err != nil {
		failed(w, err)
		return
	}
	if n := endpointsNamed(f.Endpoints, name); n > 0 {
		writeErr(w, http.StatusConflict, "tempeh.yaml has an MCP endpoint named "+name+" already, not in effect yet: reload, or name this one otherwise")
		return
	}
	if !a.inFile(w, r, ConfigOp{Append: mcpEndpointsPath, Item: d, Endpoint: name}) {
		return
	}
	a.listMCPEndpoints(w, r)
}

// setMCPEndpoint writes an endpoint anew where it stands in the list: the
// first endpoint that matches a request wins, so its place matters.
func (a *API) setMCPEndpoint(w http.ResponseWriter, r *http.Request) {
	old := r.PathValue("name")
	req, ok := a.mcpChange(w, r, old)
	if !ok || !a.mcpToFile(w) {
		return
	}
	if req.Version == "" {
		writeErr(w, http.StatusBadRequest, "version: the version of mcp.endpoints the change was made on")
		return
	}
	d := req.Endpoint
	note(r, "mcp_endpoint", old, "host", d.Host, "path", d.Path, "mode", d.Mode)
	if !a.mcpInFile(w, r, ConfigOp{Replace: mcpEndpointsPath, Item: d, Endpoint: old, Expect: req.Version}) {
		return
	}
	a.listMCPEndpoints(w, r)
}

// removeMCPEndpoint takes an endpoint out; ?version= is the list's version
// it was asked on.
func (a *API) removeMCPEndpoint(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	version := r.URL.Query().Get("version")
	if !a.mcpToFile(w) {
		return
	}
	if version == "" {
		writeErr(w, http.StatusBadRequest, "version: the version of mcp.endpoints the change was made on")
		return
	}
	note(r, "mcp_endpoint", name)
	if !a.mcpInFile(w, r, ConfigOp{Remove: mcpEndpointsPath, Endpoint: name, Expect: version}) {
		return
	}
	a.listMCPEndpoints(w, r)
}

// mcpInFile is inFile, with what confedit says of the item in words.
func (a *API) mcpInFile(w http.ResponseWriter, r *http.Request, op ConfigOp) bool {
	f, err := a.fileEndpoints()
	if err != nil {
		failed(w, err)
		return false
	}
	n := endpointsNamed(f.Endpoints, op.Endpoint)
	switch {
	case f.Version != op.Expect:
		writeErr(w, http.StatusConflict, "tempeh.yaml changed since it was read: mcp.endpoints: open it again to see what changed")
		return false
	case n == 0:
		writeErr(w, http.StatusNotFound, "tempeh.yaml has no MCP endpoint named "+op.Endpoint)
		return false
	case n > 1:
		writeErr(w, http.StatusConflict, "tempeh.yaml has more than one MCP endpoint named "+op.Endpoint+": give them names of their own there")
		return false
	}
	return a.inFile(w, r, op)
}

// ---- allowing what an endpoint refused ---------------------------------------

// MCPAllowRequest is the body of POST /v1/mcp/allow: one thing an endpoint
// refused (a decision's mcp.tool, mcp.method, mcp.origin or mcp.client), to
// allow from now on. Version is that of mcp.endpoints, as for a change.
type MCPAllowRequest struct {
	Endpoint string `json:"endpoint"`
	Kind     string `json:"kind"` // tool, method, origin or client
	Value    string `json:"value"`
	Version  string `json:"version"`
}

// mcpLiteral is a tool or method name taken as it is: what a refused
// request named is the client's to choose, so it must not become a glob
// ("*" would allow every tool).
var mcpLiteral = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)

func globAny(globs []string, s string) (string, bool) {
	for _, g := range globs {
		if ok, _ := path.Match(g, s); ok {
			return g, true
		}
	}
	return "", false
}

// allowError says why allowing is not one click: the endpoint allows it
// already (409), a pattern of its deny list refuses it, which one click
// must not widen (409), or the value is no name, origin or address (400).
type allowError struct {
	status int
	msg    string
}

func (e *allowError) Error() string { return e.msg }

// allowIn changes d so that it allows what the request names, as little as
// that takes: a tool comes off the deny list where it is named there as it
// is, and onto the allow list where there is one; a method, an origin or an
// address onto its list where there is one.
func (a *API) allowIn(d *MCPEndpointDoc, kind, v string) error {
	already := func(what string) error {
		return &allowError{http.StatusConflict, fmt.Sprintf("%s already allows %s", what, v)}
	}
	switch kind {
	case "tool":
		if !mcpLiteral.MatchString(v) {
			return &allowError{http.StatusBadRequest, "value: a tool's name as it is, without * ? or ["}
		}
		var allow, deny []string
		if d.Tools != nil {
			allow, deny = slices.Clone(d.Tools.Allow), slices.Clone(d.Tools.Deny)
		}
		changed := false
		if i := slices.Index(deny, v); i >= 0 {
			deny, changed = slices.Delete(deny, i, i+1), true
		}
		if g, ok := globAny(deny, v); ok {
			return &allowError{http.StatusConflict, fmt.Sprintf("tools.deny refuses %s by %q: change that pattern to allow it", v, g)}
		}
		if _, ok := globAny(allow, v); len(allow) > 0 && !ok {
			allow, changed = append(allow, v), true
		}
		if !changed {
			return already("its tools list")
		}
		d.Tools = &MCPToolsDoc{Allow: allow, Deny: deny}
	case "method":
		if !mcpLiteral.MatchString(v) {
			return &allowError{http.StatusBadRequest, "value: a method's name as it is, without * ? or ["}
		}
		if _, ok := globAny(d.Methods, v); len(d.Methods) == 0 || ok {
			return already("its methods list")
		}
		d.Methods = append(slices.Clone(d.Methods), v)
	case "origin":
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil ||
			u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" || len(v) > 300 {
			return &allowError{http.StatusBadRequest, "value: an origin, like https://claude.ai"}
		}
		o := strings.ToLower(u.Scheme + "://" + u.Host)
		for _, have := range d.Origins {
			if strings.EqualFold(strings.TrimSuffix(have, "/"), o) {
				return already("its origins")
			}
		}
		d.Origins = append(slices.Clone(d.Origins), o)
	case "client":
		addr, err := a.addrOf(v)
		if err != nil {
			return &allowError{http.StatusBadRequest, "value: " + err.Error()}
		}
		addr = addr.Unmap()
		if onion.Circuit(addr) {
			// A Tor circuit's address is new with each circuit: nobody to allow.
			return &allowError{http.StatusBadRequest, "value: an onion service visitor has no address of its own to allow"}
		}
		if len(d.Clients) == 0 {
			return &allowError{http.StatusConflict, "it has no clients list: anyone may call it"}
		}
		for _, c := range d.Clients {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				if ip, ierr := netip.ParseAddr(c); ierr == nil {
					p = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())
				}
			}
			if p.IsValid() && p.Contains(addr) {
				return already("its clients list")
			}
		}
		d.Clients = append(slices.Clone(d.Clients), addr.String())
	default:
		return &allowError{http.StatusBadRequest, "kind: tool, method, origin or client"}
	}
	return nil
}

// allowMCP allows one thing an endpoint refused, written into its entry of
// mcp.endpoints where it stands, as a change on the dashboard is.
func (a *API) allowMCP(w http.ResponseWriter, r *http.Request) {
	var req MCPAllowRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if !a.mcpToFile(w) {
		return
	}
	if req.Version == "" {
		writeErr(w, http.StatusBadRequest, "version: the version of mcp.endpoints the change was made on")
		return
	}
	f, err := a.fileEndpoints()
	if err != nil {
		failed(w, err)
		return
	}
	at := -1
	for i, d := range f.Endpoints {
		if d.Name == req.Endpoint || d.Name == "" && defaultEndpointName(d.Host, d.Path) == req.Endpoint {
			if at >= 0 {
				writeErr(w, http.StatusConflict, "tempeh.yaml has more than one MCP endpoint named "+req.Endpoint+": give them names of their own there")
				return
			}
			at = i
		}
	}
	if at < 0 {
		writeErr(w, http.StatusNotFound, "tempeh.yaml has no MCP endpoint named "+req.Endpoint)
		return
	}
	d := f.Endpoints[at]
	shownValue := req.Value
	if req.Kind == "client" {
		shownValue = a.shown(req.Value)
	}
	note(r, "mcp_endpoint", req.Endpoint, "allow", req.Kind, "value", shownValue)
	if err := a.allowIn(&d, req.Kind, req.Value); err != nil {
		var ae *allowError
		if errors.As(err, &ae) {
			writeErr(w, ae.status, ae.msg)
			return
		}
		failed(w, err)
		return
	}
	if err := a.checkEndpoint(&d, req.Endpoint); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.mcpInFile(w, r, ConfigOp{Replace: mcpEndpointsPath, Item: d, Endpoint: req.Endpoint, Expect: req.Version}) {
		return
	}
	a.listMCPEndpoints(w, r)
}
