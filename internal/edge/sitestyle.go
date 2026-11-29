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
	ref, err := url.ParseRequestURI(target) // escaped as sent; the path decoded once here
	if err != nil {
		return nil, err
	}
	p, query := ref.Path, ref.RawQuery
	c := s.routeAt(host, p)
	u := c.up
	if u == nil {
		return nil, errors.New("no route of " + host + " takes " + p)
	}
	if c.route != nil && c.route.strip != "" {
		to := url.URL{Path: p}
		if !stripPrefix(&to, c.route.strip) {
			return nil, errors.New(p + " is not under " + c.route.strip)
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
	h.Set("User-Agent", "tempeh site-style")
	h.Set("Accept", accept)
	h.Set("Accept-Encoding", "gzip")
	// As a visitor's request through a proxy that ended TLS: an app that
	// sends plain HTTP to https would otherwise redirect forever.
	h.Set("X-Forwarded-Proto", "https")
	h.Set("X-Forwarded-Host", host)
	resp, err := u.client.Do(req)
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
