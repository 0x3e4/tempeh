package agentsearch

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/markdown"
	"github.com/0x3e4/tempeh/internal/robots"
)

// Token is the name the crawler goes by in robots.txt: a site leaves its
// pages out of the search with "User-agent: tempeh-search" and Disallow.
const Token = "tempeh-search"

// Fetched is what the upstream answered to a GET of the crawler's.
type Fetched struct {
	Status   int
	Type     string // Content-Type
	Location string // of a redirect
	Robots   string // X-Robots-Tag
	Body     []byte // decompressed, at most the bound asked
	// Refused: tempeh's rules would refuse an anonymous visitor this
	// page, so it was not fetched.
	Refused bool
}

// Getter fetches target (a path with its query) of host from the upstream
// a visitor's GET of it reaches, as an anonymous visitor: no cookie, no
// redirect followed.
type Getter func(ctx context.Context, host, target string, max int64) (*Fetched, error)

// Options bound a crawl.
type Options struct {
	MaxPages int           // pages fetched (default 10000)
	Depth    int           // links followed from the start page or a sitemap (default 5)
	Every    time.Duration // between two fetches (default 500ms: two a second)
}

func (o Options) withDefaults() Options {
	if o.MaxPages <= 0 {
		o.MaxPages = 10_000
	}
	if o.Depth <= 0 {
		o.Depth = 5
	}
	if o.Every <= 0 {
		o.Every = 500 * time.Millisecond
	}
	return o
}

// Report says how a crawl went.
type Report struct {
	Pages   int    `json:"pages"`   // pages read into the index
	Fetched int    `json:"fetched"` // requests made
	Skipped int    `json:"skipped"` // pages robots.txt, noindex or their type kept out
	Failed  int    `json:"failed"`  // fetches that failed or did not answer 200
	Chunks  int    `json:"chunks"`
	Took    string `json:"took"`
	Error   string `json:"error,omitempty"`
	// Full: the index reached its bound (MaxChunks, or its bytes of
	// text); it holds the pages read until then.
	Full bool `json:"full,omitempty"`
}

const (
	maxPage     = 2 << 20 // a page fetched (markdown.MaxBytes)
	maxSitemap  = 10 << 20
	maxSitemaps = 50
)

type queued struct {
	target string // path and query
	depth  int
}

// Crawl reads the pages of host as the upstream serves them: the start
// page and the sitemaps (named in robots.txt, or /sitemap.xml), then the
// links of each page on the same host, breadth first. robots.txt is
// followed for Token (and *), and so are a page's noindex and nofollow.
// scheme is how visitors reach the host, for the pages' addresses.
func Crawl(ctx context.Context, get Getter, scheme, host string, o Options) ([]Chunk, Report) {
	o = o.withDefaults()
	start := time.Now()
	var rep Report
	var chunks []Chunk
	tick := time.NewTicker(o.Every)
	defer tick.Stop()
	wait := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
			return true
		}
	}
	fetch := func(target string, max int64) (*Fetched, bool) {
		if rep.Fetched >= o.MaxPages+maxSitemaps+1 || !wait() {
			return nil, false
		}
		rep.Fetched++
		f, err := get(ctx, host, target, max)
		if err != nil {
			rep.Failed++
			return nil, true
		}
		return f, true
	}

	// robots.txt as RFC 9309 has it: none (4xx) allows everything; one
	// that cannot be read (5xx, no answer) allows nothing, and the crawl
	// stops; a redirect on the host is followed five times.
	var rules *robots.File
	var sitemaps []string
	target := "/robots.txt"
	for hops := 0; ; hops++ {
		f, ok := fetch(target, 512<<10)
		switch {
		case !ok:
			rep.finish(start, ctx)
			return nil, rep
		case f == nil || f.Status >= 500 || f.Refused:
			rep.Error = "robots.txt could not be read: the crawl waits, as RFC 9309 has it"
			rep.finish(start, ctx)
			return nil, rep
		case f.Status >= 300 && f.Status < 400 && hops < 5:
			if target = onHost(resolve(target, f.Location), host, true); target != "" {
				continue
			}
		case f.Status == http.StatusOK:
			rules = robots.Parse(f.Body)
			sitemaps = sitemapsOf(f.Body, host)
		}
		break
	}
	allowed := func(target string) bool { return rules == nil || rules.Allowed(Token, target) }
	if len(sitemaps) == 0 {
		sitemaps = []string{"/sitemap.xml"}
	}
	stored := 0 // bytes of text in the chunks, against maxStored

	seen := map[string]bool{}
	var queue []queued
	add := func(target string, depth int) {
		if target == "" || seen[target] || len(seen) >= 4*o.MaxPages || depth > o.Depth {
			return
		}
		seen[target] = true
		queue = append(queue, queued{target, depth})
	}
	add("/", 0)
	// Sitemaps, an index of sitemaps one level deep.
	for i := 0; i < len(sitemaps) && i < maxSitemaps && ctx.Err() == nil; i++ {
		if !allowed(sitemaps[i]) {
			continue
		}
		f, ok := fetch(sitemaps[i], maxSitemap)
		if !ok {
			break
		}
		if f == nil || f.Status != http.StatusOK {
			continue
		}
		locs, nested := readSitemap(f.Body)
		for _, l := range locs {
			add(onHost(l, host, true), 0)
		}
		for _, n := range nested {
			if t := hostPath(n, host, true); t != "" && len(sitemaps) < maxSitemaps {
				sitemaps = append(sitemaps, t)
			}
		}
	}

	for len(queue) > 0 && rep.Pages < o.MaxPages && len(chunks) < MaxChunks && ctx.Err() == nil {
		q := queue[0]
		queue = queue[1:]
		if !allowed(q.target) {
			rep.Skipped++
			continue
		}
		f, ok := fetch(q.target, maxPage)
		if !ok {
			break
		}
		if f == nil {
			continue
		}
		if f.Refused { // the rules would refuse a visitor it
			rep.Skipped++
			continue
		}
		if f.Status >= 300 && f.Status < 400 {
			add(onHost(resolve(q.target, f.Location), host, false), q.depth)
			continue
		}
		mt, _, _ := mime.ParseMediaType(f.Type)
		if f.Status != http.StatusOK {
			rep.Failed++
			continue
		}
		if mt != "text/html" && mt != "application/xhtml+xml" {
			rep.Skipped++
			continue
		}
		page := &url.URL{Scheme: scheme, Host: host}
		if u, err := url.Parse(q.target); err == nil {
			page = page.ResolveReference(u)
		}
		p, err := markdown.Convert(f.Body, page)
		if err != nil {
			rep.Failed++
			continue
		}
		says := strings.ToLower(p.Robots + "," + f.Robots)
		if !strings.Contains(says, "nofollow") && !strings.Contains(says, "none") {
			for _, l := range p.Links {
				add(onHost(l, host, false), q.depth+1)
			}
		}
		if strings.Contains(says, "noindex") || strings.Contains(says, "none") {
			rep.Skipped++
			continue
		}
		rep.Pages++
		for _, c := range Chunks(page.String(), p.Meta.Title, p.Body) {
			if len(chunks) >= MaxChunks || stored+len(c.Text) > maxStored {
				rep.Full = true
				break
			}
			stored += len(c.Text) + len(c.Title) + len(c.Heading)
			chunks = append(chunks, c)
		}
		if rep.Full {
			break // the index holds what it can: the pages read so far
		}
	}
	rep.Chunks = len(chunks)
	rep.finish(start, ctx)
	return chunks, rep
}

func (rep *Report) finish(start time.Time, ctx context.Context) {
	rep.Took = time.Since(start).Round(time.Second).String()
	if err := ctx.Err(); err != nil && rep.Error == "" {
		rep.Error = err.Error()
	}
}

// sitemapsOf are the sitemaps robots.txt names on host, as paths.
func sitemapsOf(body []byte, host string) []string {
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "sitemap") {
			continue
		}
		if t := hostPath(strings.TrimSpace(v), host, true); t != "" && len(out) < maxSitemaps {
			out = append(out, t)
		}
	}
	return out
}

// readSitemap reads a sitemap's addresses, or a sitemap index's sitemaps;
// gzipped too.
func readSitemap(body []byte) (locs, nested []string) {
	if len(body) > 2 && body[0] == 0x1f && body[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, nil
		}
		b, err := io.ReadAll(io.LimitReader(zr, maxSitemap))
		if err != nil {
			return nil, nil
		}
		body = b
	}
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	index := false
	for len(locs)+len(nested) < 100_000 {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "sitemapindex":
			index = true
		case "loc":
			var v string
			if dec.DecodeElement(&v, &se) == nil {
				if index {
					nested = append(nested, strings.TrimSpace(v))
				} else {
					locs = append(locs, strings.TrimSpace(v))
				}
			}
		}
	}
	return locs, nested
}

// skipped are kinds of files a page's links name that are no pages.
var skipped = []string{".pdf", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".zip", ".gz", ".tar", ".mp4", ".mp3",
	".webm", ".css", ".js", ".json", ".xml", ".woff", ".woff2", ".ttf", ".exe", ".dmg", ".iso"}

// onHost is a page's address as a path and query of host, "" when it is
// on another host, no web address, or a file that is no page (an image,
// a PDF). Links of a page keep no query (a calendar or a filter makes
// endless pages of one); a sitemap's do.
func onHost(raw, host string, keepQuery bool) string {
	p := hostPath(raw, host, keepQuery)
	lower, _, _ := strings.Cut(strings.ToLower(p), "?")
	for _, s := range skipped {
		if strings.HasSuffix(lower, s) {
			return ""
		}
	}
	return p
}

// hostPath is an address as a path (and, with keepQuery, query) of host,
// "" when it is on another host or no web address.
func hostPath(raw, host string, keepQuery bool) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	if u.Host != "" && !strings.EqualFold(u.Hostname(), host) && !strings.EqualFold(u.Host, host) {
		return ""
	}
	// Written as Go writes the path it decodes: /%61ccount is /account,
	// as robots.txt is checked against and the fetch asks for.
	p := (&url.URL{Path: u.Path}).EscapedPath()
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	clean := path.Clean(p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	if keepQuery && u.RawQuery != "" {
		return clean + "?" + u.RawQuery
	}
	return clean
}

// resolve is a redirect's Location against the page that answered it.
func resolve(from, loc string) string {
	base, err := url.Parse(from)
	if err != nil {
		return ""
	}
	l, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	return base.ResolveReference(l).String()
}

// ErrNoHost means no host of the index is named.
var ErrNoHost = errors.New("no such host in the search")
