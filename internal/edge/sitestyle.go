package edge

import (
	"compress/flate"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/agentsearch"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/page"
	"github.com/0x3e4/tempeh/internal/sitestyle"
)

// theme is the theme of host's pages, with the site's look where
// pages.from_site takes part of it.
func (s *Server) theme(lim *hotLimits, host string) *page.Theme {
	th := lim.pages.For(host)
	if s.Sites != nil {
		th = s.Sites.Apply(th, host)
	}
	return th
}

// addedHost says whether host was added at runtime (the dashboard's
// hosts): its look is read as for a host of tempeh.yaml.
func (s *Server) addedHost(host string) bool {
	return slices.Contains(s.Hosts.Names(), host)
}

// SetSites starts keeping the site looks in st; before tempeh serves.
func (s *Server) SetSites(st *sitestyle.Store) {
	s.Sites = st
	s.configureSites()
}

// configureSites tells the site looks the theme and the hosts named:
// those of tempeh.yaml, those added at runtime and the routes' hosts.
func (s *Server) configureSites() {
	lim := s.limits.Load()
	if s.Sites == nil || lim == nil {
		return
	}
	hosts := slices.Clone(lim.hosts)
	hosts = append(hosts, s.Hosts.Names()...)
	for h := range lim.routes {
		hosts = append(hosts, h)
	}
	s.Sites.Configure(lim.pages, hosts)
}

// SiteGet is how the site looks are read (sitestyle.Getter): a GET of
// target on host from the upstream a visitor's GET of it reaches, as
// tempeh's own robots.txt and API documents are, without anything of a
// visitor's. It follows no redirect.
func (s *Server) SiteGet(ctx context.Context, host, target, accept string, max int64) (*sitestyle.Response, error) {
	resp, err := s.upstreamGet(ctx, host, target, "tempeh site-style", accept)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out := &sitestyle.Response{Status: resp.StatusCode, Type: resp.Header.Get("Content-Type"), Location: resp.Header.Get("Location")}
	if resp.StatusCode != http.StatusOK {
		return out, nil
	}
	out.Body, err = cutBody(resp.Body, resp.Header.Get("Content-Encoding"), max)
	return out, err
}

// CrawlGet is how tempeh crawls a host for its search (agent_search, an
// agentsearch.Getter): as SiteGet, under the crawler's name.
func (s *Server) CrawlGet(ctx context.Context, host, target string, max int64) (*agentsearch.Fetched, error) {
	if s.crawlRefused(host, target) {
		return &agentsearch.Fetched{Status: http.StatusForbidden, Refused: true}, nil
	}
	if target == RobotsPath {
		// The file tempeh answers a visitor (robots.hosts), not only the
		// upstream's: the search keeps out what its lines keep out.
		if own, ok := s.ownRobots(ctx, host); ok {
			out := &agentsearch.Fetched{Status: own.Status, Type: "text/plain; charset=utf-8"}
			if own.Status == http.StatusOK {
				out.Body = own.Body
				if int64(len(out.Body)) > max {
					out.Body = out.Body[:max]
				}
			}
			return out, nil
		}
	}
	resp, err := s.upstreamGet(ctx, host, target, agentsearch.Token, "text/html, application/xhtml+xml;q=0.9, */*;q=0.5")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out := &agentsearch.Fetched{Status: resp.StatusCode, Type: resp.Header.Get("Content-Type"), Location: resp.Header.Get("Location"),
		Robots: strings.Join(resp.Header.Values("X-Robots-Tag"), ", ")}
	if resp.StatusCode != http.StatusOK {
		return out, nil
	}
	out.Body, err = cutBody(resp.Body, resp.Header.Get("Content-Encoding"), max)
	return out, err
}

// visitorAddress is the client tempeh's own fetches come from, to the
// upstream (X-Forwarded-For) and to the rules a crawl asks: an address of
// no one (TEST-NET-1), outside every network an app or a rule trusts, so
// a page that opens to tempeh's own address (Require local, an admin
// page for private networks) does not open to them.
const visitorAddress = "192.0.2.10"

// crawlRefused reports whether tempeh's rules would refuse an anonymous
// visitor a GET of target on host (block, labyrinth): what a page is kept
// from people for, a crawl does not read into a search everyone reads.
// Asked as the rule tester asks, nothing counted.
func (s *Server) crawlRefused(host, target string) bool {
	path, query, _ := strings.Cut(target, "?")
	req := &engine.Request{ID: "search-crawl", DryRun: true, Time: time.Now().UTC(), ClientIP: visitorAddress, Method: http.MethodGet,
		Scheme: "https", Host: host, Path: path, Query: query, Proto: "HTTP/1.1",
		Headers: map[string]string{"host": host, "user-agent": agentsearch.Token, "accept": "text/html"}}
	req.Backend = s.chooseRoute(req, true).backendName() // a rule may keep a backend's pages to some
	req.API = s.apiOf(req)                               // and an API's check its undocumented ones
	d := s.evaluate(s.Engine.Rules(), req)
	return d.Action == engine.ActionBlock || d.Action == engine.ActionLabyrinth ||
		d.Action == engine.ActionTarpit && s.cfg.Tarpit.Then == "block" // refused after the wait
}

// upstreamGet is a GET of target on host from the upstream a visitor's
// GET of it reaches, without anything of a visitor's, following no
// redirect, from visitorAddress as the upstream reads it; the caller
// closes the body.
func (s *Server) upstreamGet(ctx context.Context, host, target, agent, accept string) (*http.Response, error) {
	ref, err := url.ParseRequestURI(target) // escaped as sent; the path decoded once here
	if err != nil {
		return nil, err
	}
	c := s.routeAt(host, ref.Path)
	if c.up == nil {
		return nil, errors.New("no route of " + host + " takes " + ref.Path)
	}
	strip := ""
	if c.route != nil {
		strip = c.route.strip
	}
	return routeGet(ctx, c.up, strip, host, ref.Path, ref.RawQuery, agent, accept)
}

// routeGet is upstreamGet's GET of path (decoded) and query on host from
// u, the upstream of a route that takes strip off: what goes upstream is
// what a visitor's GET of it through that route sends, without anything
// of a visitor's.
func routeGet(ctx context.Context, u *upstream, strip, host, p, query, agent, accept string) (*http.Response, error) {
	if strip != "" {
		to := url.URL{Path: p}
		if !stripPrefix(&to, strip) {
			return nil, errors.New(p + " is not under " + strip)
		}
		p = to.Path
	}
	t := *u.target
	t.Path = strings.TrimSuffix(t.Path, "/") + p
	t.RawPath, t.RawQuery = "", query
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = u.sendHost(host)
	h := req.Header
	h.Set("User-Agent", agent)
	h.Set("Accept", accept)
	h.Set("Accept-Encoding", "gzip")
	// As a visitor's request through a proxy that ended TLS: an app that
	// sends plain HTTP to https would otherwise redirect forever.
	h.Set("X-Forwarded-Proto", "https")
	h.Set("X-Forwarded-Host", host)
	h.Set("X-Forwarded-For", visitorAddress) // not tempeh's own address, which an app may trust
	h.Set("X-Real-IP", visitorAddress)
	return u.client.Do(req)
}

// cutBody reads at most max bytes of a body, without its gzip or deflate
// encoding. A longer one is cut, compressed or not: the end of a page
// holds nothing tempeh reads that its head doesn't.
func cutBody(body io.Reader, encoding string, max int64) ([]byte, error) {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		r = body
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(io.LimitReader(body, max))
		if err != nil {
			return nil, errors.New("not gzip, though it says so")
		}
		r = gz
	case "deflate":
		r = flate.NewReader(io.LimitReader(body, max))
	default:
		return nil, errors.New("an answer in an encoding tempeh doesn't read (" + encoding + ")")
	}
	out, err := io.ReadAll(io.LimitReader(r, max))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && len(out) == 0 {
		return nil, err
	}
	return out, nil // what came before an error or the cut
}
