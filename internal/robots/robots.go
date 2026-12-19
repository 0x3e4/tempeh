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

// closeGroup ends a run of User-agent lines with no rule after it: crawlers
// (and Parse) join User-agent lines across empty lines, so lines after
// such a run would apply to its bots too. An empty Disallow allows
// everything, as a group without rules does.
const closeGroup = "Disallow:\n"

// Compose is the robots.txt of upstream (the site's own file) with lines
// after it, separated by an empty line, each ending in a newline. Where
// both together would pass MaxSize, what crawlers read, the upstream's
// file is cut at the end of a line so the lines added still fit: cut
// reports that. Where the upstream's file (as kept) ends in User-agent
// lines with no rule after them, closeGroup ends that group first, so the
// lines added stay a group of their own.
func Compose(upstream []byte, lines string) (out []byte, cut bool) {
	if bytes.IndexByte(upstream, '\r') >= 0 {
		// A lone \r ends a line for some crawlers: as \n, the cut and the
		// group the file ends in are the ones they see.
		upstream = bytes.ReplaceAll(bytes.ReplaceAll(upstream, []byte("\r\n"), []byte("\n")), []byte("\r"), []byte("\n"))
	}
	lines = strings.TrimRight(lines, "\n") + "\n"
	room := MaxSize - len(lines) - 2 - len(closeGroup)
	if room < 0 {
		room = 0
	}
	if len(upstream) > room {
		cut = true
		upstream = upstream[:room]
		if i := bytes.LastIndexByte(upstream, '\n'); i >= 0 {
			upstream = upstream[:i+1]
		} else {
			upstream = nil
		}
	}
	out = make([]byte, 0, len(upstream)+len(lines)+2+len(closeGroup))
	out = append(out, upstream...)
	if len(out) > 0 {
		if out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
		if openGroup(upstream) {
			out = append(out, closeGroup...)
		}
		out = append(out, '\n')
	}
	return append(out, lines...), cut
}

// openGroup reports whether data, read as Parse reads it, ends in a run
// of User-agent lines that no Allow or Disallow line has followed.
func openGroup(data []byte) bool {
	open := false
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // as Parse does
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		if i := bytes.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		key, _, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		switch strings.ToLower(string(bytes.TrimSpace(key))) {
		case "user-agent":
			open = true
		case "allow", "disallow":
			open = false
		}
	}
	return open
}
