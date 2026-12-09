// Package markdown turns a site's HTML page into Markdown for an AI agent
// that asks for it (Accept: text/markdown): the page's content as text an
// agent reads at a fraction of the tokens, its links absolute, what a
// reader does not see left out.
//
// What goes: scripts, styles and what draws (svg, canvas); the site's
// navigation and its page header, footer and asides (those of an article
// stay); form controls; and what the page hides from people (hidden,
// aria-hidden, display:none), where text meant only for an agent would
// stand. With a <main> (or one <article>), only it is read.
//
// What comes first: YAML front matter of the page's title, description
// and image, as its meta tags say; what comes last: its JSON-LD, as it
// is. The HTML is the site's, and anyone's who can write into it: the
// reader is bounded in depth, the output in size, every URL resolved and
// only http(s) and relative ones kept.
package markdown

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// Meta is what the page's head says of it.
type Meta struct {
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Image       string `json:"image,omitempty"`
}

// Page is a page converted.
type Page struct {
	Meta     Meta
	Body     string   // the content, as Markdown
	JSONLD   []string // the page's structured data, as it is
	Markdown []byte   // all of it: front matter, body, JSON-LD
	// Links are the web addresses the page links to, its navigation's
	// too, absolute, each once (a crawler follows them); Robots is what
	// its <meta name="robots"> says (noindex, nofollow).
	Links  []string
	Robots string
}

// maxLinks bounds the links a page gives.
const maxLinks = 2000

// Bounds on what the reader takes.
const (
	maxDepth    = 256      // elements nested deeper are not read
	maxJSONLD   = 64 << 10 // one structured data block
	maxMetaText = 2000     // a title, description or image URL
)

// Convert reads an HTML page fetched from base (the page's own URL: its
// relative links resolve against it, or against its <base href>).
func Convert(src []byte, base *url.URL) (*Page, error) {
	safe, ok := reconstructWithin(src, reconstructPerByte*len(src)+reconstructFloor)
	if !ok {
		return nil, ErrTooMuch
	}
	doc, err := html.Parse(bytes.NewReader(safe))
	if err != nil {
		return nil, err
	}
	c := &conv{base: base, left: workPerByte*len(src) + workFloor}
	head, body := parts(doc)
	if head != nil {
		c.readHead(head)
	}
	p := &Page{Meta: c.meta, JSONLD: c.jsonLD(doc), Links: c.links(doc), Robots: c.robots}
	if body != nil {
		p.Body = strings.Join(c.blocks(contentRoot(body), 0), "\n\n")
	}
	if c.left < 0 {
		return nil, ErrTooMuch
	}
	p.Markdown = assemble(p)
	if len(p.Markdown) > 2*len(src)+workFloor {
		return nil, ErrTooMuch
	}
	return p, nil
}

// ErrTooMuch means a page would take more work, or make more Markdown,
// than its size allows: nested so that each level copies all it holds
// again. Its HTML goes as it is.
var ErrTooMuch = errors.New("the page takes more to convert than its size allows")

// The work a page may take, in bytes of text made, copies included: a few
// times its size, as quotes, lists and emphasis copy what they hold once
// each, and more is a page built to cost.
const (
	workPerByte = 8
	workFloor   = 256 << 10
	maxPrefix   = 8    // quote and list levels that prefix their lines; deeper ones do not
	maxRows     = 1000 // rows of a table
	maxCols     = 32   // cells of a row
)

type conv struct {
	base   *url.URL
	meta   Meta
	robots string // <meta name="robots">
	left   int    // work left; below zero, the conversion stops
}

// links are the http(s) addresses of every <a href> of the document,
// navigation included, each once, in order; none with rel=nofollow.
func (c *conv) links(doc *html.Node) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(n *html.Node, depth int)
	walk = func(n *html.Node, depth int) {
		if depth > maxDepth || len(out) >= maxLinks {
			return
		}
		if n.Type == html.ElementNode && n.DataAtom == atom.A {
			href, _ := attr(n, "href")
			rel, _ := attr(n, "rel")
			if l := c.link(href); l != "" && !strings.Contains(strings.ToLower(rel), "nofollow") {
				if u, err := url.Parse(l); err == nil {
					u.Fragment = ""
					if l = u.String(); !seen[l] {
						seen[l] = true
						out = append(out, l)
					}
				}
			}
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch, depth+1)
		}
	}
	walk(doc, 0)
	return out
}

// spend takes the work of making s from what is left, and says whether
// there is any left.
func (c *conv) spend(s string) bool {
	c.left -= len(s)
	return c.left >= 0
}

// parts finds <head> and <body> (the parser always makes both).
func parts(doc *html.Node) (head, body *html.Node) {
	for n := doc.FirstChild; n != nil; n = n.NextSibling {
		if n.Type == html.ElementNode && n.DataAtom == atom.Html {
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				switch c.DataAtom {
				case atom.Head:
					head = c
				case atom.Body:
					body = c
				}
			}
		}
	}
	return head, body
}

func attr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if a.Namespace == "" && strings.EqualFold(a.Key, key) {
			return a.Val, true
		}
	}
	return "", false
}

// readHead takes the base URL and what the meta tags say. The plain
// names win over Open Graph's, wherever each stands; <title> comes last.
func (c *conv) readHead(head *html.Node) {
	var title, ogTitle, desc, ogDesc, image, docTitle string
	baseSet := false
	for n := head.FirstChild; n != nil; n = n.NextSibling {
		if n.Type != html.ElementNode {
			continue
		}
		switch n.DataAtom {
		case atom.Base:
			if href, ok := attr(n, "href"); ok && !baseSet {
				baseSet = true
				if u, err := c.resolve(href); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
					c.base = u
				}
			}
		case atom.Title:
			if docTitle == "" {
				docTitle = textOf(n)
			}
		case atom.Meta:
			content, _ := attr(n, "content")
			name, _ := attr(n, "name")
			prop, _ := attr(n, "property")
			switch strings.ToLower(name) {
			case "title":
				title = first(title, content)
			case "description":
				desc = first(desc, content)
			case "robots":
				c.robots = strings.ToLower(clip(strings.TrimSpace(c.robots + " " + content)))
			}
			switch strings.ToLower(first(prop, name)) {
			case "og:title":
				ogTitle = first(ogTitle, content)
			case "og:description":
				ogDesc = first(ogDesc, content)
			case "og:image", "og:image:url":
				image = first(image, content)
			}
		}
	}
	c.meta.Title = clip(squash(first(title, ogTitle, docTitle)))
	c.meta.Description = clip(squash(first(desc, ogDesc)))
	if image != "" {
		c.meta.Image = clip(c.link(image))
	}
}

func first(s ...string) string {
	for _, v := range s {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func clip(s string) string {
	if len(s) <= maxMetaText {
		return s
	}
	s = s[:maxMetaText]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// jsonLD is the text of each <script type="application/ld+json">, in order.
func (c *conv) jsonLD(doc *html.Node) []string {
	var out []string
	var walk func(n *html.Node, depth int)
	walk = func(n *html.Node, depth int) {
		if depth > maxDepth || len(out) >= 16 {
			return
		}
		if n.Type == html.ElementNode && n.DataAtom == atom.Script {
			if t, _ := attr(n, "type"); strings.EqualFold(strings.TrimSpace(t), "application/ld+json") {
				if s := strings.TrimSpace(textOf(n)); s != "" && len(s) <= maxJSONLD && json.Valid([]byte(s)) {
					out = append(out, s)
				}
			}
			return
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch, depth+1)
		}
	}
	walk(doc, 0)
	return out
}

// contentRoot is what is read of the body: its <main> (or role=main) when
// there is one, its one <article> when there is one, else all of it.
func contentRoot(body *html.Node) *html.Node {
	var mains, articles []*html.Node
	var walk func(n *html.Node, depth int)
	walk = func(n *html.Node, depth int) {
		if depth > maxDepth || hidden(n) {
			return
		}
		if n.Type == html.ElementNode {
			role, _ := attr(n, "role")
			switch {
			case n.DataAtom == atom.Main || strings.EqualFold(role, "main"):
				mains = append(mains, n)
				return
			case n.DataAtom == atom.Article:
				articles = append(articles, n)
				return
			}
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch, depth+1)
		}
	}
	walk(body, 0)
	switch {
	case len(mains) == 1:
		return mains[0]
	case len(mains) == 0 && len(articles) == 1:
		return articles[0]
	}
	return body
}

// displayNone finds a style that hides the element.
var displayNone = regexp.MustCompile(`(?i)(^|;)\s*(display\s*:\s*none|visibility\s*:\s*hidden)\s*(!important\s*)?(;|$)`)

// hidden reports whether an element is hidden from people.
func hidden(n *html.Node) bool {
	if n.Type != html.ElementNode {
		return false
	}
	if _, ok := attr(n, "hidden"); ok {
		return true
	}
	if v, _ := attr(n, "aria-hidden"); strings.EqualFold(strings.TrimSpace(v), "true") {
		return true
	}
	if v, ok := attr(n, "style"); ok && displayNone.MatchString(v) {
		return true
	}
	return false
}

// dropped reports whether an element and all it holds are left out: what
// draws or runs, the site's navigation and frame, form controls.
func dropped(n *html.Node) bool {
	if n.Type == html.CommentNode {
		return true
	}
	if n.Type != html.ElementNode {
		return false
	}
	if n.Namespace != "" { // svg, math
		return true
	}
	switch n.DataAtom {
	case atom.Script, atom.Style, atom.Noscript, atom.Template, atom.Svg, atom.Math, atom.Canvas, atom.Iframe, atom.Object,
		atom.Embed, atom.Audio, atom.Video, atom.Map, atom.Nav, atom.Input, atom.Select, atom.Textarea, atom.Button,
		atom.Option, atom.Datalist, atom.Dialog, atom.Head, atom.Link, atom.Meta:
		return true
	case atom.Header, atom.Footer, atom.Aside:
		return !inArticle(n) // the page's frame; an article's own header stays
	}
	if role, _ := attr(n, "role"); slicesContains([]string{"navigation", "banner", "contentinfo", "search", "dialog", "alertdialog"}, strings.ToLower(role)) {
		return true
	}
	return hidden(n)
}

func slicesContains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func inArticle(n *html.Node) bool {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Type == html.ElementNode && (p.DataAtom == atom.Article || p.DataAtom == atom.Main) {
			return true
		}
	}
	return false
}

// block elements start a block of their own.
var blockAtoms = map[atom.Atom]bool{
	atom.Address: true, atom.Article: true, atom.Aside: true, atom.Blockquote: true, atom.Body: true, atom.Details: true,
	atom.Dd: true, atom.Div: true, atom.Dl: true, atom.Dt: true, atom.Fieldset: true, atom.Figcaption: true, atom.Figure: true,
	atom.Footer: true, atom.Form: true, atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true, atom.H5: true, atom.H6: true,
	atom.Header: true, atom.Hgroup: true, atom.Hr: true, atom.Legend: true, atom.Li: true, atom.Main: true, atom.Ol: true,
	atom.P: true, atom.Pre: true, atom.Section: true, atom.Summary: true, atom.Table: true, atom.Ul: true, atom.Menu: true,
	atom.Center: true, atom.Caption: true,
}

func isBlock(n *html.Node) bool { return n.Type == html.ElementNode && blockAtoms[n.DataAtom] }

// blocks renders what n holds as blocks of Markdown: a run of inline
// content is a paragraph, each block element its own.
func (c *conv) blocks(n *html.Node, depth int) []string {
	if depth > maxDepth || c.left < 0 {
		return nil
	}
	var out, run []string
	flush := func() {
		if t := tidyInline(strings.Join(run, "")); t != "" && c.spend(t) {
			out = append(out, t)
		}
		run = nil
	}
	for ch := n.FirstChild; ch != nil && c.left >= 0; ch = ch.NextSibling {
		if dropped(ch) {
			continue
		}
		if isBlock(ch) {
			flush()
			out = append(out, c.block(ch, depth+1)...)
			continue
		}
		run = append(run, c.inline(ch, depth+1))
	}
	flush()
	return out
}

func (c *conv) block(n *html.Node, depth int) []string {
	switch n.DataAtom {
	case atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6:
		level := int(n.Data[1] - '0')
		if t := oneLine(c.inlineOf(n, depth)); t != "" {
			return []string{strings.Repeat("#", level) + " " + t}
		}
		return nil
	case atom.Hr:
		return []string{"* * *"} // not ---: a line of dashes next to text could pass for front matter
	case atom.Pre:
		f := fence(rawText(n, depth), codeLang(n))
		if !c.spend(f) {
			return nil
		}
		return []string{f}
	case atom.Blockquote:
		inner := c.blocks(n, depth)
		if len(inner) == 0 {
			return nil
		}
		if quoteDepth(n) > maxPrefix { // deeper still: no more > before its lines
			return inner
		}
		q := prefixLines(strings.Join(inner, "\n\n"), "> ", "> ")
		if !c.spend(q) {
			return nil
		}
		return []string{q}
	case atom.Ul, atom.Ol, atom.Menu:
		if l := c.list(n, depth); l != "" {
			return []string{l}
		}
		return nil
	case atom.Table:
		if t := c.table(n, depth); t != "" {
			return []string{t}
		}
		return nil
	case atom.Dt:
		if t := oneLine(c.inlineOf(n, depth)); t != "" {
			return []string{"**" + t + "**"}
		}
		return nil
	case atom.Summary:
		if t := oneLine(c.inlineOf(n, depth)); t != "" {
			return []string{"**" + t + "**"}
		}
		return nil
	case atom.Figcaption, atom.Caption:
		if t := oneLine(c.inlineOf(n, depth)); t != "" {
			return []string{"*" + t + "*"}
		}
		return nil
	}
	return c.blocks(n, depth)
}

// list renders a list's items, each with its marker, what an item holds
// beyond its first line indented under it.
func (c *conv) list(n *html.Node, depth int) string {
	ordered := n.DataAtom == atom.Ol
	num := 1
	if s, ok := attr(n, "start"); ok && ordered {
		if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && v >= 0 && v < 1e9 {
			num = v
		}
	}
	var items []string
	deep := listDepth(n) >= maxPrefix
	for li := n.FirstChild; li != nil && c.left >= 0; li = li.NextSibling {
		if li.Type != html.ElementNode || dropped(li) {
			continue
		}
		var inner []string
		if li.DataAtom == atom.Li {
			inner = c.blocks(li, depth+1)
		} else { // a list inside a list, or text, without an <li>
			inner = c.block(li, depth+1)
		}
		if len(inner) == 0 {
			continue
		}
		marker := "- "
		if ordered {
			marker = strconv.Itoa(num) + ". "
			num++
		}
		pad := strings.Repeat(" ", len(marker))
		if deep { // deeper still: its items stand at the margin, not indented again
			pad = ""
		}
		item := prefixLines(strings.Join(inner, "\n\n"), marker, pad)
		if !c.spend(item) {
			return ""
		}
		items = append(items, item)
	}
	return strings.Join(items, "\n")
}

// quoteDepth is how many quotes n stands in, itself included.
func quoteDepth(n *html.Node) int {
	d := 0
	for p := n; p != nil; p = p.Parent {
		if p.Type == html.ElementNode && p.DataAtom == atom.Blockquote {
			d++
		}
	}
	return d
}

// listDepth is how many lists n stands in.
func listDepth(n *html.Node) int {
	d := 0
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Type == html.ElementNode && (p.DataAtom == atom.Ul || p.DataAtom == atom.Ol || p.DataAtom == atom.Menu) {
			d++
		}
	}
	return d
}

// table renders a table as GitHub's Markdown writes one: its first row the
// header, each cell on one line.
func (c *conv) table(n *html.Node, depth int) string {
	var rows [][]string
	var walk func(n *html.Node, d int)
	walk = func(n *html.Node, d int) {
		if d > 4 {
			return
		}
		for ch := n.FirstChild; ch != nil && len(rows) < maxRows && c.left >= 0; ch = ch.NextSibling {
			if ch.Type != html.ElementNode || dropped(ch) {
				continue
			}
			switch ch.DataAtom {
			case atom.Thead, atom.Tbody, atom.Tfoot:
				walk(ch, d+1)
			case atom.Tr:
				var row []string
				for cell := ch.FirstChild; cell != nil && len(row) < maxCols && c.left >= 0; cell = cell.NextSibling {
					if cell.Type == html.ElementNode && (cell.DataAtom == atom.Td || cell.DataAtom == atom.Th) && !dropped(cell) {
						t := strings.ReplaceAll(oneLine(strings.Join(c.blocks(cell, depth+1), " ")), "|", `\|`)
						c.spend(t)
						row = append(row, t)
					}
				}
				if len(row) > 0 {
					rows = append(rows, row)
				}
			}
		}
	}
	walk(n, 0)
	if len(rows) == 0 {
		return ""
	}
	cols := 0
	for _, r := range rows {
		cols = max(cols, len(r))
	}
	line := func(r []string) string {
		cells := make([]string, cols)
		copy(cells, r)
		l := "| " + strings.Join(cells, " | ") + " |"
		c.spend(l)
		return l
	}
	sep := make([]string, cols)
	for i := range sep {
		sep[i] = "---"
	}
	out := []string{line(rows[0]), "| " + strings.Join(sep, " | ") + " |"}
	for _, r := range rows[1:] {
		out = append(out, line(r))
	}
	return strings.Join(out, "\n")
}

// inlineOf renders what n holds as inline text, blocks inside it as well.
func (c *conv) inlineOf(n *html.Node, depth int) string {
	var b strings.Builder
	for ch := n.FirstChild; ch != nil && c.left >= 0; ch = ch.NextSibling {
		if !dropped(ch) {
			b.WriteString(c.inline(ch, depth+1))
		}
	}
	s := b.String()
	if !c.spend(s) { // each level of emphasis copies what it holds: counted
		return ""
	}
	return s
}

// inline renders a node as inline Markdown; its whitespace is collapsed by
// tidyInline later.
func (c *conv) inline(n *html.Node, depth int) string {
	if depth > maxDepth {
		return ""
	}
	switch n.Type {
	case html.TextNode:
		// A line break in the source is a space: only a <br> breaks a line.
		return escape(sourceBreaks.Replace(n.Data))
	case html.ElementNode:
	default:
		return ""
	}
	if dropped(n) {
		return ""
	}
	switch n.DataAtom {
	case atom.Br:
		return "\n"
	case atom.A:
		text := strings.TrimSpace(c.inlineOf(n, depth))
		href, _ := attr(n, "href")
		if h := strings.TrimSpace(href); h == "" || strings.HasPrefix(h, "#") {
			return text // a place on this page (a permalink ¶): its text
		}
		link := c.link(href)
		switch {
		case link == "":
			return text
		case text == "":
			return " <" + link + "> "
		}
		return "[" + oneLine(text) + "](" + destination(link) + ")"
	case atom.Img:
		alt, _ := attr(n, "alt")
		src, _ := attr(n, "src")
		link := c.link(src)
		alt = oneLine(escape(alt))
		if link == "" {
			return alt
		}
		return "![" + alt + "](" + destination(link) + ")"
	case atom.Strong, atom.B:
		return wrap(c.inlineOf(n, depth), "**")
	case atom.Em, atom.I, atom.Cite, atom.Dfn:
		return wrap(c.inlineOf(n, depth), "*")
	case atom.Del, atom.S, atom.Strike:
		return wrap(c.inlineOf(n, depth), "~~")
	case atom.Code, atom.Kbd, atom.Samp, atom.Tt:
		return code(rawText(n, depth))
	case atom.Pre:
		return code(rawText(n, depth))
	}
	if isBlock(n) { // a block in a line (a <div> in a link): its text, apart
		return " " + strings.Join(c.blocks(n, depth), " ") + " "
	}
	return c.inlineOf(n, depth)
}

// link resolves a URL of the page; "" for one that is no web address
// (javascript:, data:, mailto: and the like) or does not parse.
func (c *conv) link(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := c.resolve(raw)
	if err != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return ""
	}
	return u.String()
}

func (c *conv) resolve(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if c.base != nil {
		u = c.base.ResolveReference(u)
	}
	return u, nil
}

// destination is a link's target as Markdown takes it: in <> when it has
// spaces or parentheses.
func destination(link string) string {
	if strings.ContainsAny(link, " ()<>") {
		return "<" + strings.NewReplacer("<", "%3C", ">", "%3E", " ", "%20").Replace(link) + ">"
	}
	return link
}

func wrap(s, mark string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return s
	}
	lead := s[:len(s)-len(strings.TrimLeft(s, " \t\n"))]
	trail := s[len(strings.TrimRight(s, " \t\n")):]
	return lead + mark + t + mark + trail
}

// code is text as inline code: in more backticks than it holds in a row.
func code(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	ticks := strings.Repeat("`", longestRun(s, '`')+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		return ticks + " " + s + " " + ticks
	}
	return ticks + s + ticks
}

// fence is text as a fenced code block, in more backticks than it holds.
func fence(s, lang string) string {
	s = strings.Trim(s, "\n")
	ticks := strings.Repeat("`", max(3, longestRun(s, '`')+1))
	return ticks + lang + "\n" + s + "\n" + ticks
}

// codeLang is a code block's language as its class names it
// (language-go, lang-go).
var langClass = regexp.MustCompile(`(?:^|\s)(?:language|lang)-([A-Za-z0-9_+#.-]{1,32})(?:\s|$)`)

func codeLang(pre *html.Node) string {
	for _, n := range []*html.Node{pre, pre.FirstChild} {
		if n == nil || n.Type != html.ElementNode {
			continue
		}
		if cl, _ := attr(n, "class"); cl != "" {
			if m := langClass.FindStringSubmatch(cl); m != nil {
				return m[1]
			}
		}
	}
	return ""
}

func longestRun(s string, r byte) int {
	best, cur := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == r {
			cur++
			best = max(best, cur)
		} else {
			cur = 0
		}
	}
	return best
}

// rawText is the text n holds as it is written: a code block's lines.
func rawText(n *html.Node, depth int) string {
	var b strings.Builder
	var walk func(n *html.Node, d int)
	walk = func(n *html.Node, d int) {
		if d > maxDepth {
			return
		}
		switch {
		case n.Type == html.TextNode:
			b.WriteString(n.Data)
		case n.Type == html.ElementNode && n.DataAtom == atom.Br:
			b.WriteString("\n")
		case n.Type == html.ElementNode && dropped(n):
		default:
			for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
				walk(ch, d+1)
			}
		}
	}
	for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
		walk(ch, depth+1)
	}
	return b.String()
}

// textOf is all the text under n, as it is.
func textOf(n *html.Node) string { return rawText(n, 0) }

// escape keeps text from reading as Markdown it is not.
var escaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "`", "\\`", "[", `\[`, "]", `\]`, "<", `\<`)

func escape(s string) string { return escaper.Replace(s) }

// sourceBreaks are the line breaks of the HTML source: spaces, as a
// browser shows them.
var sourceBreaks = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ")

var spaces = regexp.MustCompile(`[ \t\r\f\v\x{00a0}]+`)

// tidyInline collapses a paragraph's whitespace: one space between words,
// line breaks only where a <br> put them, no line starting so that it
// would read as a heading, quote or list item.
func tidyInline(s string) string {
	lines := strings.Split(s, "\n")
	out := lines[:0]
	for _, l := range lines {
		l = strings.TrimSpace(spaces.ReplaceAllString(l, " "))
		if l == "" {
			continue
		}
		out = append(out, guardStart(l))
	}
	return strings.Join(out, "\n")
}

var listLike = regexp.MustCompile(`^(\d{1,9})([.)])(\s|$)`)

// guardStart escapes what at the start of a line would make it a heading,
// quote, list item or rule.
func guardStart(l string) string {
	switch {
	case strings.HasPrefix(l, "#"), strings.HasPrefix(l, ">"), strings.HasPrefix(l, "-"), strings.HasPrefix(l, "+ "),
		strings.HasPrefix(l, "="), strings.HasPrefix(l, "|"):
		// A heading, quote or list item; a line of dashes (front matter, a
		// heading's underline, a rule) or a table's row: text, escaped.
		return `\` + l
	}
	if m := listLike.FindStringSubmatchIndex(l); m != nil {
		return l[:m[3]] + `\` + l[m[3]:]
	}
	return l
}

func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

// oneLine is inline text on one line.
func oneLine(s string) string { return squash(s) }

// prefixLines puts first before the first line of s and rest before each
// other one that is not empty.
func prefixLines(s, first, rest string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		switch {
		case i == 0:
			lines[i] = first + l
		case l == "":
			lines[i] = strings.TrimRight(rest, " ")
		default:
			lines[i] = rest + l
		}
	}
	return strings.Join(lines, "\n")
}

// assemble puts the front matter, the body and the JSON-LD together.
func assemble(p *Page) []byte { return assembleWith(p, nil) }

// FrontMatter is the YAML front matter of a page's meta and more (keys in
// the order given, each value a string or a mapping of strings, as JSON
// writes it, which YAML reads as it is); "" when there is nothing to say.
func FrontMatter(m Meta, more [][2]any) string {
	var lines []string
	add := func(k, v string) {
		if v == "" {
			return
		}
		lines = append(lines, k+": "+quote(v))
	}
	add("title", m.Title)
	add("description", m.Description)
	add("image", m.Image)
	for _, kv := range more {
		k, _ := kv[0].(string)
		switch v := kv[1].(type) {
		case string:
			add(k, v)
		case [][2]string:
			if len(v) == 0 {
				continue
			}
			lines = append(lines, k+":")
			for _, e := range v {
				if e[1] == "" {
					continue
				}
				lines = append(lines, "  "+e[0]+": "+quote(e[1]))
			}
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "---\n" + strings.Join(lines, "\n") + "\n---\n"
}

// quote is s as a double-quoted string JSON writes and YAML reads, its <,
// > and & as they are.
func quote(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}
