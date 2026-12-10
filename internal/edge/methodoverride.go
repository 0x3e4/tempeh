package edge

import (
	"net/http"
	"net/textproto"
	"strings"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/mcp"
	"github.com/0x3e4/tempeh/internal/stats"
)

// overrideHeaders name a method a POST is to run as: X-HTTP-Method-Override
// (Laravel, Symfony, Rails, ASP.NET, Express's method-override) first, the
// one network.method_override judges by; X-HTTP-Method (OData) and
// X-Method-Override, which pass only alongside it, naming the same.
var overrideHeaders = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

// isOverrideHeader reports whether the header named k is one of
// overrideHeaders in any spelling, "_" read as "-" as CGI-style servers
// read it.
func isOverrideHeader(k string) bool {
	dashed := textproto.CanonicalMIMEHeaderKey(strings.ReplaceAll(k, "_", "-"))
	for _, h := range overrideHeaders {
		if dashed == h {
			return true
		}
	}
	return false
}

// methodOverride returns the method r runs as at the upstream where
// network.method_override keeps the override headers for its host, or ""
// when they are to go. Only what every framework reads alike counts: a
// POST (no gRPC call) with one X-HTTP-Method-Override line naming one
// method of overrideMethod's; the other two, if sent, once each and
// naming the same; and none of them named in Connection, which would take
// it away on the way. Never on an MCP endpoint (or its OAuth metadata):
// MCP servers run the POST, and the guard reads its JSON-RPC message by
// the method. Anything else, the app could run as POST (Rack and
// Symfony refuse a list or an unknown word) or as another method, so the
// headers go and tempeh judges the POST.
func (s *Server) methodOverride(r *http.Request, path string) string {
	if r.Method != http.MethodPost || grpcTyped(r.Header) {
		return ""
	}
	lim := s.limits.Load()
	if lim == nil || lim.networkFor == nil || lim.networkFor(stats.Host(r.Host)).MethodOverride != "keep" {
		return ""
	}
	if ep, discovery := mcp.Match(lim.mcp, r.Host, engine.NormalizePath(path)); ep != nil || discovery {
		return ""
	}
	main := r.Header[overrideHeaders[0]]
	if len(main) != 1 {
		return ""
	}
	method, ok := overrideMethod(main[0])
	if !ok {
		return ""
	}
	for _, h := range overrideHeaders[1:] {
		switch v := r.Header[h]; len(v) {
		case 0:
		case 1:
			if m, ok := overrideMethod(v[0]); !ok || m != method {
				return ""
			}
		default:
			return ""
		}
	}
	for _, v := range r.Header["Connection"] {
		for t := range strings.SplitSeq(v, ",") {
			if isOverrideHeader(strings.TrimSpace(t)) {
				return ""
			}
		}
	}
	return method
}

// overrideMethod returns v in capitals if it names a method every
// framework runs a POST as: PUT, PATCH, DELETE, OPTIONS, LINK or UNLINK
// (Rack's list but GET and HEAD, which Symfony 8 ignores). net/http has
// trimmed it; a space left over makes it no method, which is safe. ASCII
// letters only are put in capitals, as Unicode would make "ſ" an S that
// PHP's strtoupper does not.
func overrideMethod(v string) (string, bool) {
	b := []byte(v)
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	switch m := string(b); m {
	case http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, "LINK", "UNLINK":
		return m, true
	}
	return "", false
}

// overrideLeft reports whether r carries an override header, in any
// spelling, that its upstream must not get: all of them but those a kept
// override was judged by (judged, the method r was judged as). With auth
// requests the proxy passes the request on, so tempeh cannot take them
// away: such a request is blocked.
func overrideLeft(r *http.Request, judged string) bool {
	keep := judged != r.Method
	for k := range r.Header {
		if isOverrideHeader(k) && (!keep || !isOwnSpelling(k)) {
			return true
		}
	}
	return false
}

// isOwnSpelling reports whether k is one of overrideHeaders as Go spells
// it, not with "_".
func isOwnSpelling(k string) bool {
	for _, h := range overrideHeaders {
		if k == h {
			return true
		}
	}
	return false
}
