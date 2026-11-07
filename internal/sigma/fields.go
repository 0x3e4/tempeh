package sigma

import (
	"encoding/base64"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/0x3e4/tempeh/internal/engine"
)

// getter extracts the candidate values of a field from a request. known is
// false when the value does not exist yet (the response status during the
// request phase). Several values mean "match if any of them matches", which
// is how raw and percent-decoded forms are checked together.
type getter func(r *engine.Request) (vals engine.Values, known bool)

// memoized wraps a value function so it runs once per request.
func memoized(key string, f func(*engine.Request) []string) getter {
	return func(r *engine.Request) (engine.Values, bool) { return r.Memo(key, f), true }
}

func one(s string) []string { return []string{s} }

// targets are the request properties a Sigma field can be mapped to.
var targets = map[string]getter{
	"method": memoized("method", func(r *engine.Request) []string { return one(r.Method) }),
	"path":   memoized("path", func(r *engine.Request) []string { return engine.PathVariants(r.Path) }),
	"query":  memoized("query", func(r *engine.Request) []string { return engine.Variants(r.Query) }),
	"uri":    memoized("uri", (*engine.Request).URIVariants),
	// uriq serves cs-uri-query: path+query, and the path alone so that
	// endswith/equality rules written for a path still match when the
	// attacker appends a query string.
	"uriq": memoized("uriq", func(r *engine.Request) []string {
		return append(r.URIVariants(), engine.PathVariants(r.Path)...)
	}),
	"url":             memoized("url", func(r *engine.Request) []string { return engine.Variants(fullURL(r)) }),
	"host":            memoized("host", func(r *engine.Request) []string { return one(r.Host) }),
	"ua":              memoized("ua", func(r *engine.Request) []string { return one(r.Header("user-agent")) }),
	"referer":         memoized("referer", func(r *engine.Request) []string { return engine.Variants(r.Header("referer")) }),
	"cookie":          memoized("cookie", func(r *engine.Request) []string { return engine.Variants(r.Header("cookie")) }),
	"ctype":           memoized("ctype", func(r *engine.Request) []string { return one(r.Header("content-type")) }),
	"proto":           memoized("proto", func(r *engine.Request) []string { return one(r.Proto) }),
	"ip":              memoized("ip", func(r *engine.Request) []string { return one(r.ClientIP) }),
	"ext":             memoized("ext", func(r *engine.Request) []string { return one(extension(engine.NormalizePath(r.Path))) }),
	"username":        memoized("username", func(r *engine.Request) []string { return one(basicUser(r.Header("authorization"))) }),
	"ja4":             memoized("ja4", func(r *engine.Request) []string { return one(r.TLS.JA4) }),
	"sni":             memoized("sni", func(r *engine.Request) []string { return one(r.TLS.SNI) }),
	"client.category": memoized("client.category", func(r *engine.Request) []string { return one(r.Client.Category) }),
	"client.family":   memoized("client.family", func(r *engine.Request) []string { return one(r.Client.UAFamily) }),
	"client.bot":      memoized("client.bot", func(r *engine.Request) []string { return one(r.Client.Bot) }),
	"client.operator": memoized("client.operator", func(r *engine.Request) []string { return one(r.Client.Operator) }),
	"client.ai_purpose": memoized("client.ai_purpose", func(r *engine.Request) []string {
		return one(r.Client.AIPurpose)
	}),
	"client.verified_by": memoized("client.verified_by", func(r *engine.Request) []string {
		return one(r.Client.VerifiedBy)
	}),
	"body.type":  memoized("body.type", func(r *engine.Request) []string { return one(r.Body.Type) }),
	"body.field": memoized("body.field", func(r *engine.Request) []string { return r.Body.Fields }),
	"body.field_count": memoized("body.field_count", func(r *engine.Request) []string {
		return one(strconv.Itoa(r.Body.FieldCount))
	}),
	"body.files": memoized("body.files", func(r *engine.Request) []string { return one(strconv.Itoa(r.Body.Files)) }),
	"body.depth": memoized("body.depth", func(r *engine.Request) []string { return one(strconv.Itoa(r.Body.Depth)) }),
	"mcp.method": memoized("mcp.method", func(r *engine.Request) []string { return r.MCP.Methods }),
	"mcp.tool":   memoized("mcp.tool", func(r *engine.Request) []string { return r.MCP.Tools }),
	"mcp.resource": memoized("mcp.resource", func(r *engine.Request) []string {
		return r.MCP.Resources
	}),
	"status": func(r *engine.Request) (engine.Values, bool) {
		if r.Status == 0 {
			return engine.Values{}, false
		}
		return engine.NewValues(one(strconv.Itoa(r.Status))), true
	},
}

// DefaultFieldMap maps Sigma field names (W3C extended log format, as used
// by the SigmaHQ webserver and proxy rules) to request properties.
//
// SigmaHQ webserver rules routinely look for path fragments in cs-uri-query
// (many log pipelines store the whole request target there), so it is
// matched against path and query together.
var DefaultFieldMap = map[string]string{
	// logsource category: webserver
	"cs-method":       "method",
	"cs-uri-stem":     "path",
	"cs-uri-query":    "uriq",
	"cs-uri":          "uri",
	"cs-host":         "host",
	"c-useragent":     "ua",
	"cs-user-agent":   "ua",
	"cs-useragent":    "ua",
	"cs(user-agent)":  "ua",
	"cs-referer":      "referer",
	"cs(referer)":     "referer",
	"cs-cookie":       "cookie",
	"cs(cookie)":      "cookie",
	"cs-content-type": "ctype",
	"cs-username":     "username",
	"cs-version":      "proto",
	"sc-status":       "status",
	"c-ip":            "ip",
	"src_ip":          "ip",
	// logsource category: proxy
	"c-uri":           "url",
	"c-uri-stem":      "path",
	"c-uri-query":     "query",
	"c-uri-extension": "ext",
	"r-dns":           "host",
	// logsource product: tempeh (fields only tempeh knows)
	"ja4":                "ja4",
	"tls.sni":            "sni",
	"client.category":    "client.category",
	"client.family":      "client.family",
	"client.bot":         "client.bot",
	"client.operator":    "client.operator",
	"client.ai_purpose":  "client.ai_purpose",
	"client.verified_by": "client.verified_by",
	// what tempeh read of the body before the rules ran
	"body.type":        "body.type",
	"body.field":       "body.field",
	"body.field_count": "body.field_count",
	"body.files":       "body.files",
	"body.depth":       "body.depth",
	// MCP endpoints
	"mcp.method":   "mcp.method",
	"mcp.tool":     "mcp.tool",
	"mcp.resource": "mcp.resource",
}

// presence overrides the getter used for null and |exists checks where the
// matching getter returns more than the field itself.
var presence = map[string]string{"uriq": "query"}

// resolveField finds the getters for a Sigma field name: one for matching
// values and one for null / |exists checks. A target of the form
// "header:<name>" reads an arbitrary request header.
func resolveField(field string, fieldMap map[string]string) (match, exists getter, err error) {
	if field == "" { // "'|all': [...]": keywords with modifiers
		return keywords, keywords, nil
	}
	target, ok := fieldMap[strings.ToLower(field)]
	if !ok {
		return nil, nil, fmt.Errorf("unsupported field %q", field)
	}
	if h, ok := strings.CutPrefix(target, "header:"); ok {
		h = strings.ToLower(h)
		g := memoized("header:"+h, func(r *engine.Request) []string { return engine.Variants(r.Header(h)) })
		return g, g, nil
	}
	g, ok := targets[target]
	if !ok {
		return nil, nil, fmt.Errorf("field %q maps to unknown target %q", field, target)
	}
	if p, ok := presence[target]; ok {
		return g, targets[p], nil
	}
	return g, g, nil
}

// keywords is the haystack for Sigma keyword searches (detection items that
// are plain lists of strings): roughly an access-log line.
var keywords = memoized("_keywords", keywordHaystack)

func keywordHaystack(r *engine.Request) []string {
	rest := " " + r.Proto + " " + r.Header("user-agent") + " " + r.Header("referer") + " " + r.Host
	out := make([]string, 0, 3)
	for _, u := range r.URIVariants() {
		out = append(out, r.Method+" "+u+rest)
	}
	return out
}

func fullURL(r *engine.Request) string {
	scheme := r.Scheme
	if scheme == "" {
		scheme = "http"
	}
	return scheme + "://" + r.Host + r.URI()
}

func extension(p string) string {
	return strings.TrimPrefix(strings.ToLower(path.Ext(p)), ".")
}

func basicUser(auth string) string {
	v, ok := strings.CutPrefix(auth, "Basic ")
	if !ok {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil {
		return ""
	}
	user, _, _ := strings.Cut(string(raw), ":")
	return user
}

// fieldKey names what a field reads: fields that read the same (aliases,
// the same header) share a key.
func fieldKey(field string, fieldMap map[string]string) string {
	if field == "" {
		return keywordField
	}
	target := fieldMap[strings.ToLower(field)]
	if h, ok := strings.CutPrefix(target, "header:"); ok {
		return "header:" + strings.ToLower(h)
	}
	return target
}
