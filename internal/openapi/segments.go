package openapi

import (
	"net/url"
	"slices"
	"strings"
)

// Segments is the request's path relative to the document's base path, in
// segments: raw (the path as the client sent it, still encoded) is split at
// its slashes first and each segment decoded after, so an encoded slash
// stays inside its segment. That is how OpenAPI takes a path parameter: a
// client that asks for /targets/ghcr.io%2Forg%2Fimage names one target,
// ghcr.io/org/image. "." and ".." segments resolve, and empty ones go, as
// for the normalized path.
//
// An upstream that decodes the path before it routes, and resolves dots
// after, reaches another path for a segment that hides a "." or ".."
// between encoded slashes (x%2F..%2Fadmin). For such a path, and when the
// base does not lead it, Segments splits the normalized path instead, as
// before: what the decoded path names is what counts.
func (b *Bound) Segments(raw string) []string {
	fallback := func() []string { return strings.Split(strings.Trim(b.Path, "/"), "/") }
	if strings.HasPrefix(b.Path, "\x00") {
		return []string{"\x00"} // matches no path
	}
	raw, _, _ = strings.Cut(raw, "?")
	var segs []string
	for _, s := range strings.Split(raw, "/") {
		d, err := url.PathUnescape(s)
		if err != nil {
			return fallback()
		}
		switch d {
		case "", ".":
			continue
		case "..":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
			continue
		}
		if strings.Contains(d, "/") && slices.ContainsFunc(strings.Split(d, "/"), func(p string) bool { return p == "." || p == ".." }) {
			return fallback()
		}
		segs = append(segs, d)
	}
	var base []string
	if t := strings.Trim(b.base, "/"); t != "" {
		base = strings.Split(t, "/")
	}
	if len(segs) < len(base) || !slices.Equal(segs[:len(base)], base) {
		return fallback()
	}
	if rel := segs[len(base):]; len(rel) > 0 {
		return rel
	}
	return []string{""} // the base itself: the template "/"
}
