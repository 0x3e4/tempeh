// Package mcp protects Model Context Protocol servers behind tempeh: their
// clients are programs (Claude, ChatGPT connectors, IDEs, SDKs), so the
// checks meant for browsers do not fit them, and MCP needs checks of its
// own. Endpoints are configured by host and path, never recognised by what
// a request says about itself: anyone can send an Mcp-Session-Id.
package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/onion"
)

// Endpoint is one MCP server (Streamable HTTP transport).
type Endpoint struct {
	// Name identifies the endpoint in decisions and stats (default: host+path).
	Name string `yaml:"name"`
	// Host is matched exactly, or "*.example.com" for its subdomains.
	Host string `yaml:"host"`
	// Path is the endpoint; everything below it belongs to it too.
	Path string `yaml:"path"`
	// Mode: enforce (default) or shadow (record what would be refused).
	Mode string `yaml:"mode"`
	// Auth: "bearer" (default) answers requests without a bearer token
	// with 401 and the address of the OAuth resource metadata, as MCP
	// clients expect; "upstream" leaves authentication to the server.
	Auth string `yaml:"auth"`
	// ResourceMetadata overrides the URL in that 401 (default: RFC 9728's
	// https://<host>/.well-known/oauth-protected-resource<path>).
	ResourceMetadata string `yaml:"resource_metadata"`
	// Clients restricts the endpoint to these addresses or networks
	// (internal servers); empty: anyone.
	Clients []string `yaml:"clients"`
	// Origins are the browser origins allowed besides the endpoint's own.
	// MCP servers must check Origin against DNS rebinding.
	Origins []string `yaml:"origins"`
	// Methods allows only these JSON-RPC methods ("tools/*" for a group);
	// empty: all.
	Methods []string `yaml:"methods"`
	// Tools filters tools/call by tool name (globs): deny wins, and with
	// an allow list only those tools may be called.
	Tools struct {
		Allow []string `yaml:"allow"`
		Deny  []string `yaml:"deny"`
	} `yaml:"tools"`
	// MaxBody bounds one POSTed message (default 256K); it is read whole
	// before the rules run, so they see every method and tool in it.
	MaxBody body.Size `yaml:"max_body"`
	// Rate: messages per minute per session (or per client before it has
	// one); more get 429. 0: no limit.
	Rate int `yaml:"rate"`
	// OAuthPaths on this host are part of the endpoint too, without auth
	// (clients fetch them first). Default: the OAuth and OpenID metadata.
	OAuthPaths []string `yaml:"oauth_paths"`

	clients []netip.Prefix
	host    string
}

// DefaultOAuthPaths are the metadata documents an MCP client fetches
// before it has a token (RFC 9728, RFC 8414, OpenID Connect discovery).
var DefaultOAuthPaths = []string{
	"/.well-known/oauth-protected-resource",
	"/.well-known/oauth-authorization-server",
	"/.well-known/openid-configuration",
}

// Prepare checks endpoints and fills in defaults.
func Prepare(eps []Endpoint) error {
	for i := range eps {
		e := &eps[i]
		e.host = strings.ToLower(strings.TrimSuffix(e.Host, "."))
		if e.host == "" || strings.ContainsAny(e.host, "/:") {
			return fmt.Errorf("mcp.endpoints[%d]: host must be a host name, like mcp.example.com or *.example.com", i)
		}
		if !strings.HasPrefix(e.Path, "/") || path.Clean(e.Path) != e.Path {
			return fmt.Errorf("mcp.endpoints[%d]: path must be a clean absolute path, like /mcp", i)
		}
		// A path covers what is below it; a * stands for one whole segment.
		if !wildcardOK(e.Path) {
			return fmt.Errorf("mcp.endpoints[%d]: path %q: a * stands for one whole segment, like /servers/*/mcp", i, e.Path)
		}
		for _, o := range e.OAuthPaths {
			if !strings.HasPrefix(o, "/") || !wildcardOK(o) {
				return fmt.Errorf("mcp.endpoints[%d]: oauth_paths: %q must be an absolute path; a * stands for one whole segment", i, o)
			}
		}
		if e.Name == "" {
			e.Name = e.host + e.Path
		}
		switch e.Mode {
		case "":
			e.Mode = "enforce"
		case "enforce", "shadow":
		default:
			return fmt.Errorf("mcp %s: mode must be enforce or shadow", e.Name)
		}
		switch e.Auth {
		case "":
			e.Auth = "bearer"
		case "bearer", "upstream":
		default:
			return fmt.Errorf("mcp %s: auth must be bearer or upstream", e.Name)
		}
		if e.MaxBody == 0 {
			e.MaxBody = 256 << 10
		}
		if e.OAuthPaths == nil {
			e.OAuthPaths = DefaultOAuthPaths
		}
		e.clients = nil
		for _, c := range e.Clients {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				a, aerr := netip.ParseAddr(c)
				if aerr != nil {
					return fmt.Errorf("mcp %s: clients: %q: %w", e.Name, c, err)
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			e.clients = append(e.clients, p.Masked())
		}
		for _, o := range e.Origins {
			if !strings.HasPrefix(o, "https://") && !strings.HasPrefix(o, "http://") {
				return fmt.Errorf("mcp %s: origins: %q must be like https://claude.ai", e.Name, o)
			}
		}
		for _, g := range append(append(append([]string{}, e.Methods...), e.Tools.Allow...), e.Tools.Deny...) {
			if _, err := path.Match(g, ""); err != nil {
				return fmt.Errorf("mcp %s: %q: %w", e.Name, g, err)
			}
		}
		if e.Rate < 0 {
			return fmt.Errorf("mcp %s: rate must not be negative", e.Name)
		}
	}
	return nil
}

// Match finds the endpoint a request belongs to, and whether it is one of
// the OAuth paths on its host. An OAuth path wins over the endpoint's own:
// some servers keep their authorization server below it (/mcp/oauth). But
// not for a path that is below the endpoint as written and becomes an
// OAuth path only once ;parameters are dropped or "\" is read as "/":
// "/mcp/..;/.well-known/oauth-protected-resource" reaches the MCP server
// on every router that serves /mcp/ and doesn't resolve "..;" as Tomcat
// does, so the endpoint's checks apply to it.
func Match(eps []Endpoint, host, normalizedPath string) (*Endpoint, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	p := engine.EndpointPath(normalizedPath)
	written := asWritten(normalizedPath)
	for i := range eps {
		e := &eps[i]
		if !hostMatch(e.host, host) {
			continue
		}
		for _, o := range e.OAuthPaths {
			if under(p, engine.EndpointPath(o)) {
				if under(written, asWritten(e.Path)) && !under(written, asWritten(o)) {
					return e, false
				}
				return e, true
			}
		}
		if under(p, engine.EndpointPath(e.Path)) {
			return e, false
		}
	}
	return nil, false
}

// asWritten is a path with only dot segments resolved (";", "\" and the
// rest left as they are) and folded to lower case, so that routers that
// ignore case count too.
func asWritten(p string) string {
	return strings.ToLower(path.Clean("/" + p))
}

func hostMatch(pattern, host string) bool {
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		return strings.HasSuffix(host, "."+rest)
	}
	return pattern == host
}

// Exact reports whether normalizedPath is at ep (its OAuth paths, with
// discovery) as it is written: with case, ;parameters and "\" left as
// they are. Match finds an endpoint under every spelling some router takes
// for it, so that its checks apply to all of them; only an exact match is
// spared the browser checks (challenges, attack mode). Otherwise
// "/admin/..;/.well-known/oauth-protected-resource" would skip them for a
// path that a router other than Tomcat's takes for /admin.
func Exact(ep *Endpoint, normalizedPath string, discovery bool) bool {
	p := path.Clean("/" + normalizedPath)
	if discovery {
		for _, o := range ep.OAuthPaths {
			if under(p, path.Clean("/"+o)) {
				return true
			}
		}
		return false
	}
	return under(p, path.Clean("/"+ep.Path))
}

func under(p, prefix string) bool {
	return segments(prefix) <= segments(p) && covers(p, prefix)
}

// covers reports whether p is at or below pattern, segment by segment; a
// * segment in pattern matches any one segment.
func covers(p, pattern string) bool {
	if pattern == "/" {
		return true
	}
	ps := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, q := range strings.Split(strings.TrimPrefix(pattern, "/"), "/") {
		if i >= len(ps) || ps[i] == "" || q != "*" && q != ps[i] {
			return false
		}
	}
	return true
}

func segments(p string) int {
	if p == "/" {
		return 0
	}
	return strings.Count(strings.TrimSuffix(p, "/"), "/")
}

// wildcardOK accepts * only as a whole segment, and no other glob.
func wildcardOK(p string) bool {
	if strings.ContainsAny(p, "?[") {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if strings.Contains(s, "*") && s != "*" {
			return false
		}
	}
	return true
}

// Shadow reports whether violations are only recorded.
func (e *Endpoint) Shadow() bool { return e.Mode == "shadow" }

// Kind classifies a request by its HTTP method.
func Kind(method string, discovery bool) string {
	switch {
	case discovery:
		return "discovery"
	case method == "POST":
		return "message"
	case method == "GET" || method == "HEAD":
		return "stream"
	case method == "DELETE":
		return "end"
	case method == "OPTIONS":
		return "preflight"
	}
	return method
}

// Parse fills in what a JSON-RPC message (or batch) contains. A message
// the server could read differently from tempeh is not valid: see object.
func Parse(data []byte, info *engine.MCPInfo) {
	var msgs []json.RawMessage
	trimmed := strings.TrimLeft(string(data), " \t\r\n")
	if strings.HasPrefix(trimmed, "[") {
		info.Batch = true
		if json.Unmarshal(data, &msgs) != nil || len(msgs) == 0 {
			return
		}
	} else {
		msgs = []json.RawMessage{data}
	}
	valid := true
	for _, raw := range msgs {
		m, ok := object(raw, "jsonrpc", "id", "method", "params", "result", "error")
		if !ok || !isString(m["jsonrpc"], "2.0") {
			valid = false
			continue
		}
		rawMethod, isRequest := m["method"]
		if !isRequest {
			// A response from the client (sampling, elicitation, roots).
			if _, id := m["id"]; !id || m["result"] == nil && m["error"] == nil {
				valid = false
			}
			continue
		}
		var method string
		if json.Unmarshal(rawMethod, &method) != nil {
			valid = false
			continue
		}
		info.Methods = append(info.Methods, method)
		rawParams, ok := m["params"]
		if !ok || string(rawParams) == "null" {
			continue
		}
		p, ok := object(rawParams, "name", "uri")
		if !ok {
			valid = false
			continue
		}
		var name, uri string
		if v, ok := p["name"]; ok && json.Unmarshal(v, &name) != nil ||
			p["uri"] != nil && json.Unmarshal(p["uri"], &uri) != nil {
			valid = false
			continue
		}
		switch method {
		case "tools/call":
			info.Tools = append(info.Tools, name)
		case "resources/read", "resources/subscribe":
			info.Resources = append(info.Resources, uri)
		case "prompts/get":
			info.Prompts = append(info.Prompts, name)
		}
	}
	info.Valid = valid
}

// object decodes a JSON object with exact keys, and refuses one that a
// server could read differently: MCP servers in JavaScript or Python match
// keys exactly, Go's encoding/json folds them ("NAME", even "nAMe" with a
// long s or a Kelvin sign, is "name" to it), and duplicates are resolved
// differently by different parsers. So an object is refused when two of
// its keys are equal under Unicode case folding, or when a key folds to
// one of the names that matter without being it.
func object(data []byte, names ...string) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	obj := map[string]json.RawMessage{}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, false
		}
		k := t.(string)
		f := fold(k)
		if seen[f] {
			return nil, false
		}
		seen[f] = true
		for _, n := range names {
			if f == fold(n) && k != n {
				return nil, false
			}
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		obj[k] = v
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false // something after the object
	}
	return obj, true
}

// fold maps s to a canonical form under Unicode simple case folding (each
// rune becomes the smallest rune of its folding orbit), so keys that
// strings.EqualFold and encoding/json consider equal fold to the same
// string.
func fold(s string) string {
	var b strings.Builder
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			m = min(m, f)
		}
		b.WriteRune(m)
	}
	return b.String()
}

func isString(raw json.RawMessage, want string) bool {
	var s string
	return raw != nil && json.Unmarshal(raw, &s) == nil && s == want
}

// Violation is a request the endpoint refuses.
type Violation struct {
	Limit  string // auth, client, origin, method, tool, protocol, size, rate
	Detail string
	Status int // what the client gets: 401, 403, 405, 413, 429
}

func (v *Violation) Error() string { return v.Detail }

var protocolVersion = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// Request is what Check needs to know about a request.
type Request struct {
	Method      string
	Host        string
	Path        string // normalized
	Client      netip.Addr
	Origin      string
	Auth        string // Authorization
	ContentType string
	Accept      string
	Version     string // MCP-Protocol-Version
	Complete    bool   // the whole body was read (messages)
	Exact       bool   // the path is the endpoint or OAuth path as written (Exact)
	Info        *engine.MCPInfo
}

// Check returns the first rule of the endpoint the request breaks.
func (e *Endpoint) Check(r Request) *Violation {
	if v := e.CheckRequest(r); v != nil {
		return v
	}
	if r.Info.Kind == "message" {
		if !r.Complete {
			return &Violation{"size", fmt.Sprintf("message larger than max_body (%d bytes)", e.MaxBody), 413}
		}
		if !r.Info.Valid {
			return &Violation{"protocol", "not a JSON-RPC 2.0 message", 400}
		}
		for _, m := range r.Info.Methods {
			if len(e.Methods) > 0 && !globAny(e.Methods, m) {
				return &Violation{"method", "method " + clip(m) + " not allowed", 403}
			}
		}
		for _, t := range r.Info.Tools {
			if globAny(e.Tools.Deny, t) || len(e.Tools.Allow) > 0 && !globAny(e.Tools.Allow, t) {
				return &Violation{"tool", "tool " + clip(t) + " not allowed", 403}
			}
		}
	}
	if e.Rate > 0 && r.Info.Rate1m > e.Rate {
		return &Violation{"rate", fmt.Sprintf("%d messages in the last minute, more than %d", r.Info.Rate1m, e.Rate), 429}
	}
	return nil
}

// CheckRequest checks what is known before the body is read: who, from
// which origin, which HTTP method, with a token, in the right format. The
// edge runs it first, so a request without a token never gets max_body
// buffered.
func (e *Endpoint) CheckRequest(r Request) *Violation {
	if len(e.clients) > 0 && !containsAddr(e.clients, r.Client) {
		return &Violation{"client", "not one of this MCP endpoint's clients", 403}
	}
	if r.Origin != "" && !e.originOK(r.Origin, r.Host) {
		return &Violation{"origin", fmt.Sprintf("Origin %.80q not allowed (DNS rebinding?)", r.Origin), 403}
	}
	kind := r.Info.Kind
	switch kind {
	case "discovery":
		// The metadata documents are read; the endpoints of an
		// authorization server on the same host (token, register) take
		// POSTs, when asked for as they are written: another spelling of
		// an OAuth path may reach a different handler.
		if r.Method == "POST" && r.Exact && r.Path != "" && !strings.HasPrefix(r.Path, "/.well-known/") {
			return nil
		}
		if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
			return &Violation{"method", "OAuth metadata is read with GET", 405}
		}
		return nil
	case "preflight":
		return nil
	case "message", "stream", "end":
	default:
		return &Violation{"method", "HTTP method " + clip(r.Method) + " is not part of MCP", 405}
	}
	if e.Auth == "bearer" && !bearer(r.Auth) {
		return &Violation{"auth", "no bearer token", 401}
	}
	if r.Version != "" && !protocolVersion.MatchString(r.Version) {
		return &Violation{"protocol", fmt.Sprintf("MCP-Protocol-Version %.40q is not a version", r.Version), 400}
	}
	switch kind {
	case "stream":
		if r.Method == "GET" && !strings.Contains(r.Accept, "text/event-stream") {
			return &Violation{"protocol", "GET without Accept: text/event-stream", 405}
		}
	case "message":
		if mt, _, _ := strings.Cut(r.ContentType, ";"); !strings.EqualFold(strings.TrimSpace(mt), "application/json") {
			return &Violation{"protocol", "message is not application/json", 415}
		}
	}
	return nil
}

// ResourceMetadataURL is where a client without a token finds out how to
// get one: RFC 9728's well-known path, followed by the endpoint's path as
// the request named it (a * in path is the segment it had there).
func (e *Endpoint) ResourceMetadataURL(host, normalizedPath string) string {
	if e.ResourceMetadata != "" {
		return e.ResourceMetadata
	}
	resource := e.Path
	if strings.Contains(e.Path, "*") {
		segs := strings.Split(strings.TrimPrefix(normalizedPath, "/"), "/")
		if n := segments(e.Path); n <= len(segs) {
			resource = "/" + strings.Join(segs[:n], "/")
		}
	}
	return "https://" + strings.ToLower(host) + "/.well-known/oauth-protected-resource" + resource
}

func (e *Endpoint) originOK(origin, host string) bool {
	o := strings.ToLower(strings.TrimSuffix(origin, "/"))
	h := strings.ToLower(host)
	if o == "https://"+h || o == "http://"+h {
		return true
	}
	for _, a := range e.Origins {
		if strings.EqualFold(strings.TrimSuffix(a, "/"), o) {
			return true
		}
	}
	return false
}

func bearer(auth string) bool {
	scheme, token, ok := strings.Cut(strings.TrimSpace(auth), " ")
	return ok && strings.EqualFold(scheme, "bearer") && strings.TrimSpace(token) != ""
}

func globAny(globs []string, s string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, s); ok {
			return true
		}
	}
	return false
}

func containsAddr(ps []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	// A Tor circuit (listen.onion) lies in fc00::/7, the range a container
	// network is often given, but it is an internet visitor, not an internal
	// client: it matches only an entry that names circuits.
	circuit := onion.Circuit(a)
	for _, p := range ps {
		if p.Contains(a) && (!circuit || onion.Within(p)) {
			return true
		}
	}
	return false
}

// clip shortens attacker-chosen names for reasons and logs.
func clip(s string) string {
	if len(s) > 80 {
		s = s[:80] + "..."
	}
	return fmt.Sprintf("%q", s)
}
