// Package cache keeps upstream answers that may be shared, and answers
// from them (RFC 9111, as a shared cache): only what the upstream marks
// public, or what a rule names, never what it marks private or sets a
// cookie with, never a request with credentials. Concurrent requests for
// an address that is not kept yet go upstream once (collapsing), and an
// answer past its time can stand in while it is asked again
// (stale-while-revalidate) or while the upstream fails (stale-if-error).
package cache

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// directives is a Cache-Control header, parsed: the names in lower case,
// each with its value unquoted ("" for none).
type directives map[string]string

// parseControl reads every Cache-Control line of h. ok is false when a
// directive is given twice with different values (RFC 9111 4.2.1: such an
// answer is best treated as stale) or a quoted value does not end.
func parseControl(h http.Header) (d directives, ok bool) {
	d = directives{}
	for _, line := range h.Values("Cache-Control") {
		for len(line) > 0 {
			var name, value string
			name, value, line, ok = nextDirective(line)
			if !ok {
				return d, false
			}
			if name == "" {
				continue
			}
			if old, seen := d[name]; seen && old != value {
				return d, false
			}
			d[name] = value
		}
	}
	return d, true
}

// nextDirective takes the first directive off s: its name in lower case,
// its value (a quoted one unquoted), and what follows it.
func nextDirective(s string) (name, value, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t,")
	i := strings.IndexAny(s, "=,")
	if i < 0 {
		return strings.ToLower(strings.TrimSpace(s)), "", "", true
	}
	name = strings.ToLower(strings.TrimSpace(s[:i]))
	if s[i] == ',' {
		return name, "", s[i+1:], true
	}
	s = strings.TrimLeft(s[i+1:], " \t")
	if strings.HasPrefix(s, `"`) {
		var b strings.Builder
		for j := 1; j < len(s); j++ {
			switch c := s[j]; c {
			case '\\':
				if j+1 < len(s) {
					j++
					b.WriteByte(s[j])
				}
			case '"':
				rest = s[j+1:]
				if k := strings.IndexByte(rest, ','); k >= 0 {
					rest = rest[k+1:]
				} else {
					rest = ""
				}
				return name, b.String(), rest, true
			default:
				b.WriteByte(c)
			}
		}
		return name, "", "", false
	}
	if k := strings.IndexByte(s, ','); k >= 0 {
		return name, strings.TrimSpace(s[:k]), s[k+1:], true
	}
	return name, strings.TrimSpace(s), "", true
}

// has reports whether the directive is there, with a value or without.
func (d directives) has(name string) bool {
	_, ok := d[name]
	return ok
}

// seconds is a directive's delta-seconds. ok is false without the
// directive, or with a value that is not one; a value too large to count
// is 2^31 seconds, as RFC 9111 1.2.2 has it.
func (d directives) seconds(name string) (time.Duration, bool) {
	v, ok := d[name]
	if !ok || v == "" {
		return 0, false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n > math.MaxInt32 {
		n = math.MaxInt32 + 1
	}
	return time.Duration(n) * time.Second, true
}
