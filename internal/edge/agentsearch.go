package edge

import (
	"net/http"
	"net/url"

	"github.com/0x3e4/tempeh/internal/agentsearch"
	"github.com/0x3e4/tempeh/internal/engine"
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

// searchAllows is what pages of its host's search the client asking may
// read: those the rules would let it GET (searchPageAllowed). The crawl
// read every page as an anonymous visitor (crawlRefused); a rule that
// keeps a page from this client (by its network, its country, its bot
// category) or makes it prove itself first must hold for the page's text
// in an answer too.
func (s *Server) searchAllows(rc *reqCtx) func(page string) bool {
	return func(page string) bool { return s.searchPageAllowed(rc, page) }
}

// searchPageAllowed judges the client's own request (a Snapshot: what the
// rules read of the search must not stand for the page) as a GET of page,
// as the rule tester does: nothing counted. What the request said of its
// path (the route's backend, cost, robots.txt, the labyrinth, its API's
// check of a GET) is said again of page's; what only a body, an MCP
// endpoint or a login gives it, a GET of a page has not. A challenge the client solved spares
// it as on the page itself; what the rules would block, challenge, send
// into the labyrinth or tarpit (which may end in a block, or in none when
// the tarpit is full) is not its to read.
func (s *Server) searchPageAllowed(rc *reqCtx, page string) bool {
	u, err := url.Parse(page)
	if err != nil || rc == nil || rc.req == nil {
		return false
	}
	probe := rc.req.Snapshot()
	probe.DryRun = true
	probe.Method = http.MethodGet
	probe.Path = u.EscapedPath()
	probe.SetQuery(u.RawQuery)
	if probe.Path == "" {
		probe.Path = "/"
	}
	probe.Body, probe.MCP, probe.Login = engine.BodyInfo{}, engine.MCPInfo{}, engine.LoginInfo{}
	probe.API = s.apiOf(&probe) // an API checks a GET of an undocumented page as unknown
	probe.Robots = ""
	probe.Backend = s.chooseRoute(&probe, true).backendName()
	s.checkRobots(&probe)
	probe.Labyrinth = s.maze != nil && s.isMazeLink(probe.Host, probe.Path)
	s.priceRequest(&probe, &reqCtx{})
	d := s.evaluate(s.Engine.Rules(), &probe)
	s.botsTo(&probe.Client, &d)
	s.clearDecision(rc, &d)
	switch d.Action {
	case engine.ActionBlock, engine.ActionChallenge, engine.ActionLabyrinth, engine.ActionTarpit:
		return false
	}
	return true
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
