package edge

import (
	"mime"
	"net/http"
	"net/url"

	"github.com/0x3e4/tempeh/internal/markdown"
	"github.com/0x3e4/tempeh/internal/stats"
)

// Markdown for agents (markdown.hosts, docs "Markdown for agents"): a
// request an agent asks Markdown for (Accept: text/markdown over HTML),
// once the rules let it through, goes to the upstream asking for the whole
// page; its HTML comes back as Markdown. What the rules do is the same for
// it as for a browser: this only changes the answer's form.

// markdownAsk is a request for Markdown on a host that serves it.
type markdownAsk struct {
	signal  string // the Content-Signal to send with it ("" for none)
	outcome string // what was done with the answer (markdown.Converted, ...)
}

// askMarkdown marks a request that asks for Markdown of a host serving
// it: a GET, not one that upgrades the connection.
func (s *Server) askMarkdown(r *http.Request, rc *reqCtx) {
	if r.Method != http.MethodGet || r.Header.Get("Upgrade") != "" || !markdown.Wanted(r.Header.Get("Accept")) {
		return
	}
	lim := s.limits.Load()
	if lim == nil || lim.markdownFor == nil {
		return
	}
	if on, signal := lim.markdownFor(stats.Host(rc.req.Host)); on {
		rc.markdown = &markdownAsk{signal: signal}
	}
}

// markdownAnswer makes the answer to a request for Markdown one. On a
// host that serves Markdown, every page says it depends on Accept, so a
// cache in front keeps the HTML and the Markdown of a page apart.
func (s *Server) markdownAnswer(resp *http.Response, rc *reqCtx) {
	if rc == nil || rc.req == nil {
		return
	}
	if rc.markdown == nil {
		if lim := s.limits.Load(); lim != nil && lim.markdownFor != nil && pageType(resp.Header) {
			if on, _ := lim.markdownFor(stats.Host(rc.req.Host)); on {
				markdown.AddVary(resp.Header)
			}
		}
		return
	}
	// Without the query: a link to a place on the page (#top) resolves to
	// the page, not to whatever query the request came with.
	page := &url.URL{Scheme: "http", Host: rc.req.Host, RawPath: rc.req.Path}
	if rc.req.Scheme == "https" {
		page.Scheme = "https"
	}
	if p, err := url.PathUnescape(rc.req.Path); err == nil {
		page.Path = p
	} else {
		page.Path, page.RawPath = "/", ""
	}
	rc.markdown.outcome = markdown.Respond(resp, page, markdown.Options{ContentSignal: rc.markdown.signal, More: s.searchMatter(rc)})
	s.metrics.markdownOutcome(rc.markdown.outcome)
}

// pageType reports whether an answer is a page: HTML, or Markdown.
func pageType(h http.Header) bool {
	mt, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	return mt == "text/html" || mt == "application/xhtml+xml" || mt == "text/markdown"
}
