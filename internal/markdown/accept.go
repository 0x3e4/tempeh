package markdown

import (
	"strconv"
	"strings"
)

// Wanted reports whether a request's Accept header asks for Markdown
// over HTML: text/markdown named with a weight above zero, at least as
// high as the one HTML gets (text/html, else text/*, else */*, the most
// specific range deciding, as RFC 9110 has it). A browser, which never
// names text/markdown, gets HTML; an agent sending "text/markdown,
// text/html;q=0.9" or text/markdown alone gets Markdown.
func Wanted(accept string) bool {
	if len(accept) > 4096 {
		accept = accept[:4096]
	}
	md, html, text, any := -1.0, -1.0, -1.0, -1.0
	for _, part := range strings.Split(accept, ",") {
		typ, q := mediaRange(part)
		switch typ {
		case "text/markdown":
			md = max(md, q)
		case "text/html":
			html = max(html, q)
		case "text/*":
			text = max(text, q)
		case "*/*":
			any = max(any, q)
		}
	}
	if md <= 0 {
		return false
	}
	switch {
	case html >= 0:
		return md >= html
	case text >= 0:
		return md >= text
	case any >= 0:
		return md >= any
	}
	return true
}

// mediaRange is one entry of an Accept header: its type, lower case, and
// its weight (1 without one; 0 for one that does not read).
func mediaRange(part string) (string, float64) {
	fields := strings.Split(part, ";")
	typ := strings.ToLower(strings.TrimSpace(fields[0]))
	q := 1.0
	for _, p := range fields[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || f < 0 || f > 1 {
			return typ, 0
		}
		q = f
	}
	return typ, q
}
