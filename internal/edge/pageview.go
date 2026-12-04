package edge

import (
	"net/url"
	"strings"

	"github.com/0x3e4/tempeh/internal/engine"
)

// htmlTypes are the media types of a page.
var htmlTypes = map[string]bool{"text/html": true, "application/xhtml+xml": true}

// pageView says whether a request was the view of a page on host: a GET
// let through to a page (an answer of 2xx with HTML, or 304 to a browser's
// navigation), loaded as a document, not fetched ahead in case it is opened
// (a prefetch). A browser says how it loads a page (Sec-Fetch-Dest); a
// client that does not say is taken at its word.
//
// A visit is a page view that came from outside the site: without a
// Referer, or with one of another host; from is that host, "" without one.
// A browser that keeps the Referer from its own site (Referrer-Policy:
// no-referrer) still says the request came from it, in Sec-Fetch-Site.
func pageView(r *engine.Request, allowed bool, contentType, host string) (view, visit bool, from string) {
	if !allowed || host == "" || r.Method != "GET" {
		return false, false, ""
	}
	dest, said := r.Headers["sec-fetch-dest"]
	switch {
	case said && dest != "document":
		return false, false, "" // a frame, a fetch() of a fragment, ...
	case r.Status == 304 && said:
		// A page the browser had and asked again: still unchanged, an
		// answer without a body or a type.
	case r.Status < 200 || r.Status > 299 || !htmlTypes[contentType]:
		return false, false, ""
	}
	if prefetch(r) {
		return false, false, ""
	}
	ref := r.Header("referer")
	if ref == "" {
		return true, r.Header("sec-fetch-site") != "same-origin", ""
	}
	from = refererHost(ref)
	switch {
	case from == host:
		return true, false, ""
	case from == "" && r.Header("sec-fetch-site") == "same-origin":
		return true, false, "" // a Referer not read, from the site itself
	}
	return true, true, from
}

// prefetch says whether a request fetches a page ahead of its being opened:
// Sec-Purpose (prefetch, prefetch;prerender), and the older Purpose and
// X-Moz.
func prefetch(r *engine.Request) bool {
	for _, h := range []string{"sec-purpose", "purpose", "x-moz", "x-purpose"} {
		if v := r.Header(h); v != "" && (strings.Contains(asciiLower(v), "prefetch") || strings.Contains(asciiLower(v), "preview")) {
			return true
		}
	}
	return false
}

// refererHost is the host a Referer names, normalized and copied (the
// header is the event's, and the host may be kept for days); "" if it
// names none.
func refererHost(ref string) string {
	u, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return strings.Clone(engine.NormalizeHost(u.Host))
}

// asciiLower lowercases the ASCII letters of s and nothing else, so its
// offsets are those of s.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if c := b[j]; 'A' <= c && c <= 'Z' {
					b[j] = c + 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}
