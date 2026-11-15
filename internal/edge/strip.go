package edge

import (
	"net/http"
	"net/url"
	"strings"
)

// stripPrefix takes prefix off the path of u: /api/orders becomes /orders,
// /api and /api/ become /. It reports false when the path, as it will be
// sent, is not under prefix: chooseRoute refused a path ambiguous for the
// route, so this should not happen, and the request is not sent.
func stripPrefix(u *url.URL, prefix string) bool {
	escaped := u.EscapedPath()
	if !underPath(escaped, prefix) {
		return false
	}
	rest := "/" + strings.TrimPrefix(escaped[len(prefix):], "/")
	p, err := url.PathUnescape(rest)
	if err != nil {
		return false
	}
	u.Path, u.RawPath = p, rest
	if u.EscapedPath() == u.Path {
		u.RawPath = "" // nothing escaped: Path alone says it
	}
	return true
}

// addPrefix puts prefix in front of an absolute path that is not under it
// yet: what an upstream that does not know its prefix sends back (/login)
// becomes the path a visitor reaches it at (/api/login). A path under it
// already comes from an upstream that knows (X-Forwarded-Prefix), and
// stays.
func addPrefix(p, prefix string) string {
	if !strings.HasPrefix(p, "/") || underPath(p, prefix) {
		return p
	}
	return prefix + p
}

// restorePrefix puts the route's prefix back on what the upstream sends
// back for the visitor to use: a redirect to a path on the site, and the
// Path of its cookies, which would otherwise hold for the whole host and
// reach the host's other backends.
func restorePrefix(resp *http.Response, rc *reqCtx) {
	if rc == nil || rc.route.route == nil || rc.route.route.strip == "" {
		return
	}
	prefix := rc.route.route.strip
	h := resp.Header
	for _, name := range []string{"Location", "Content-Location"} {
		v := h.Get(name)
		if v == "" {
			continue
		}
		loc, err := url.Parse(v)
		if err != nil || loc.Opaque != "" || strings.HasPrefix(v, "//") {
			continue
		}
		// The site's own: a path, or a URL naming the host the visitor
		// asked for (keepRedirect turned the upstream's own name into it).
		if loc.Host != "" && !strings.EqualFold(loc.Host, rc.req.Host) {
			continue
		}
		raw := addPrefix(loc.EscapedPath(), prefix)
		if raw == loc.EscapedPath() {
			continue
		}
		p, err := url.PathUnescape(raw)
		if err != nil {
			continue
		}
		loc.Path, loc.RawPath = p, raw
		h.Set(name, loc.String())
	}
	if cookies := h.Values("Set-Cookie"); len(cookies) > 0 {
		out := make([]string, len(cookies))
		for i, c := range cookies {
			out[i] = cookiePathWithPrefix(c, prefix)
		}
		h["Set-Cookie"] = out
	}
}

// cookiePathWithPrefix puts prefix on a Set-Cookie line's Path, when it
// has one that is not under prefix: Path=/ becomes Path=/api, Path=/cart
// becomes Path=/api/cart. A cookie without a Path holds for the directory
// of the request it came with, which is the visitor's already.
func cookiePathWithPrefix(line, prefix string) string {
	parts := strings.Split(line, ";")
	changed := false
	for i, a := range parts[1:] {
		k, v, ok := strings.Cut(a, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "path") {
			continue
		}
		v = strings.TrimSpace(v)
		nv := v
		switch {
		case v == "/":
			nv = prefix
		default:
			nv = addPrefix(v, prefix)
		}
		if nv != v {
			parts[i+1] = " Path=" + nv
			changed = true
		}
	}
	if !changed {
		return line
	}
	return strings.Join(parts, ";")
}
