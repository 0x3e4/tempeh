package engine

import (
	"net/url"
	"sort"
	"strings"
)

// Base64 values with padding no encoder writes: more than two "=", or
// "=" that do not make the length a multiple of four. Java's AVX-512
// Base64 intrinsic miscalculates its output for such input and writes out
// of bounds (CVE-2026-114938, Java4Shell); other decoders refuse it. A
// value counts from 16 characters before the padding, so that short
// words ending in "=" do not.
const (
	minBase64   = 16
	maxBadPlace = 4  // places named; one is enough for a rule
	maxPlaceLen = 48 // of a name in a place
)

// badBase64 names where r carries such a value: "path", "query:<name>",
// "cookie:<name>" or "header:<name>". Request bodies are not read here:
// rules see their field names, not their values.
func badBase64(r *Request) []string {
	var out []string
	add := func(place string) {
		if place = clipPlace(place); len(out) < maxBadPlace && !containsString(out, place) {
			out = append(out, place)
		}
	}
	for _, seg := range strings.Split(r.Path, "/") {
		if badBase64Value(seg) {
			add("path")
			break
		}
	}
	for _, pair := range strings.Split(r.Query, "&") {
		if name, v, ok := strings.Cut(pair, "="); ok && badBase64Value(v) {
			add("query:" + unescape(name))
		}
	}
	if c := r.Headers["cookie"]; c != "" {
		for _, kv := range strings.FieldsFunc(c, func(r rune) bool { return r == ';' || r == ',' }) {
			if name, v, ok := strings.Cut(strings.TrimSpace(kv), "="); ok && badBase64Value(v) {
				add("cookie:" + name)
			}
		}
	}
	names := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		if k != "cookie" {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		if badBase64Header(r.Headers[k]) {
			add("header:" + k)
		}
	}
	return out
}

// badBase64Header looks at the words of a header value ("Basic <token>",
// "keyId=a, signature=<token>"): a word that is a key and a value is
// checked by its value.
func badBase64Header(v string) bool {
	for _, w := range strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == ';' }) {
		w = strings.Trim(w, `"`)
		if i := strings.IndexByte(w, '='); i > 0 && strings.TrimRight(w, "=") != w[:i] {
			w = w[i+1:] // key=value
		}
		if badBase64Value(w) {
			return true
		}
	}
	return false
}

// badBase64Value checks one value as sent and percent-decoded once.
func badBase64Value(v string) bool {
	if badPadding(v) {
		return true
	}
	if strings.Contains(v, "%") {
		if d, err := url.PathUnescape(v); err == nil && d != v {
			return badPadding(d)
		}
	}
	return false
}

func badPadding(s string) bool {
	s = strings.Trim(s, `"`)
	body := strings.TrimRight(s, "=")
	pads := len(s) - len(body)
	if pads == 0 || len(body) < minBase64 {
		return false
	}
	for i := 0; i < len(body); i++ {
		if !isBase64Char(body[i]) {
			return false
		}
	}
	return pads > 2 || (len(body)+pads)%4 != 0
}

func isBase64Char(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_'
}

func unescape(s string) string {
	if d, err := url.QueryUnescape(s); err == nil {
		return d
	}
	return s
}

func clipPlace(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > maxPlaceLen {
		s = strings.ToValidUTF8(s[:maxPlaceLen], "")
	}
	return s
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
