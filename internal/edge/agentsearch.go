package edge

import (
	"net/http"

	"github.com/0x3e4/tempeh/internal/agentsearch"
	"github.com/0x3e4/tempeh/internal/stats"
)

// Search for agents (agent_search, docs "Search for agents"): tempeh
// answers /.well-known/search of a host it crawled (server.go), and says
// so where an agent looks, without touching a page's HTML: a Link header
// on a page, and the front matter of a page asked as Markdown.

// searchLink names the search on a page of a host that offers it.
func (s *Server) searchLink(resp *http.Response, rc *reqCtx) {
	if rc == nil || rc.req == nil || resp.StatusCode != http.StatusOK || !pageType(resp.Header) ||
		!s.AgentSearch.Serves(stats.Host(rc.req.Host)) {
		return
	}
	resp.Header.Add("Link", `<`+agentsearch.Path+`>; rel="search"; type="text/markdown"; title="Search this site"`)
}

// searchMatter is the front matter that tells an agent reading a page as
// Markdown where to search its site; nil on a host without search.
func (s *Server) searchMatter(rc *reqCtx) [][2]any {
	if rc == nil || rc.req == nil || !s.AgentSearch.Serves(stats.Host(rc.req.Host)) {
		return nil
	}
	scheme := "https"
	if rc.req.Scheme == "http" {
		scheme = "http"
	}
	return [][2]any{{"agent", [][2]string{
		{"endpoint", scheme + "://" + rc.req.Host + agentsearch.Path + "?q={query}"},
		{"method", "GET"},
		{"instructions", "Search this site's content: the answer is the pieces of its pages that match, as Markdown, each with its address."},
	}}}
}
