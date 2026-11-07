// Package robots reads robots.txt (RFC 9309) and answers whether a bot may
// fetch a path, so tempeh can hold bots to what a site asks of them.
package robots

import (
	"bufio"
	"bytes"
	"strings"
)

// File is a parsed robots.txt.
type File struct {
	groups []group
}

type group struct {
	agents []string // lowercase product tokens; "*" for any
	rules  []rule
}

type rule struct {
	allow   bool
	pattern string
}

// MaxSize is how much of a robots.txt is read (RFC 9309: at least 500 KiB).
const MaxSize = 512 << 10

// Parse reads a robots.txt. Unknown lines are ignored, as crawlers do.
func Parse(data []byte) *File {
	if len(data) > MaxSize {
		data = data[:MaxSize]
	}
	f := &File{}
	var cur *group
	lastWasAgent := false
	sc := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	sc.Buffer(make([]byte, 0, 4096), MaxSize)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch key {
		case "user-agent":
			if cur == nil || !lastWasAgent {
				f.groups = append(f.groups, group{})
				cur = &f.groups[len(f.groups)-1]
			}
			// The product token: the value up to the first space or slash.
			// A line without one ("User-agent:", "User-agent: /") names no
			// bot, but still opens or continues the group.
			if f := strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '/' }); len(f) > 0 {
				cur.agents = append(cur.agents, strings.ToLower(f[0]))
			}
			lastWasAgent = true
		case "allow", "disallow":
			lastWasAgent = false
			if cur == nil {
				continue
			}
			if value == "" {
				continue // "Disallow:" with nothing allows everything
			}
			cur.rules = append(cur.rules, rule{allow: key == "allow", pattern: value})
		default:
			// Crawl-delay, Sitemap and others don't end a run of
			// User-agent lines' rules, but they are not rules either.
		}
	}
	return f
}

// Allowed reports whether the bot (its product token, e.g. "GPTBot") may
// fetch uri (path and query). The groups naming the token apply, or else
// the "*" groups; the longest matching rule decides, allow on a tie.
func (f *File) Allowed(token, uri string) bool {
	if uri == "/robots.txt" {
		return true
	}
	token = strings.ToLower(token)
	var rules []rule
	found := false
	for _, g := range f.groups {
		for _, a := range g.agents {
			if a == token {
				rules, found = append(rules, g.rules...), true
				break
			}
		}
	}
	if !found {
		for _, g := range f.groups {
			for _, a := range g.agents {
				if a == "*" {
					rules = append(rules, g.rules...)
					break
				}
			}
		}
	}
	best, allow := -1, true
	for _, r := range rules {
		if !match(r.pattern, uri) {
			continue
		}
		if n := len(r.pattern); n > best || n == best && r.allow {
			best, allow = n, r.allow
		}
	}
	return allow
}

// match matches a robots.txt pattern: "*" is any sequence, a final "$"
// anchors the end, everything else is a prefix match.
func match(pattern, uri string) bool {
	anchored := strings.HasSuffix(pattern, "$")
	if anchored {
		pattern = pattern[:len(pattern)-1]
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(uri, parts[0]) {
		return false
	}
	pos := len(parts[0])
	for i, p := range parts[1:] {
		if i == len(parts)-2 && anchored {
			// The last part must end the URI.
			return len(uri)-len(p) >= pos && strings.HasSuffix(uri, p)
		}
		j := strings.Index(uri[pos:], p)
		if j < 0 {
			return false
		}
		pos += j + len(p)
	}
	return !anchored || pos == len(uri)
}
