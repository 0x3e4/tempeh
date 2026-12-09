package edge

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/cost"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/openapi"
)

// apiBufferBudget bounds the memory the bodies read whole for their API's
// schema may take at once, beyond limits.buffer_body. A body that finds
// the budget spent is read as any other, and if that is not all of it,
// api.body_unchecked says so.
const apiBufferBudget = 64 << 20

// matchAPI finds the OpenAPI document that covers a request, before the
// body is read: a body its operation describes is read whole, up to the
// API's max_body.
func (s *Server) matchAPI(r *http.Request, rc *reqCtx) {
	if rc.mcp != nil { // an MCP endpoint has its own checks
		return
	}
	rc.api = s.APIs.For(r.Host, engine.NormalizePath(rc.req.Path))
	if rc.api == nil || rc.auth || r.Body == nil || r.Body == http.NoBody {
		return
	}
	n := rc.api.MaxBody
	if n <= s.cfg.Limits.BufferBody {
		return
	}
	if s.apiBuffered.Add(n) > apiBufferBudget {
		s.apiBuffered.Add(-n)
		return
	}
	rc.apiReserved = n
}

// checkAPI checks the request against its operation, so the rules see
// api.unknown and api.violations.
func (s *Server) checkAPI(r *http.Request, rc *reqCtx) {
	b := rc.api
	if b == nil {
		return
	}
	req := rc.req
	in := apiRequest(b, req)
	in.ContentType = r.Header.Get("Content-Type")
	in.SkipBody = rc.auth // a reverse proxy's question has no body
	if rc.body != nil {
		in.HasBody = rc.raw == nil || len(rc.raw) > 0
		if rc.raw != nil {
			in.Body, in.BodyKnown = decoded(rc.raw, r.Header.Get("Content-Encoding"), b.MaxBody)
		}
	}
	rc.apiIn = in
	if b.Spec == nil {
		return // spec: none: only learned from
	}
	res := b.Spec.Check(in)
	rc.apiResult = &res
	req.API = engine.APIInfo{Name: b.Name, Operation: res.Operation, Unknown: res.Unknown,
		Violations: res.Violations, BodyUnchecked: res.BodyUnchecked}
}

// apiRequest is what of req its API's operation is checked by, but for
// its body.
func apiRequest(b *openapi.Bound, req *engine.Request) *openapi.Request {
	q, _ := url.ParseQuery(req.Query) // what does not parse is left out, as the upstream would
	return &openapi.Request{Method: req.Method, Path: b.Path, Segments: b.Segments(req.Path), Query: q,
		Header: func(n string) (string, bool) { v, ok := req.Headers[n]; return v, ok }}
}

// apiOf is what checkAPI says of req, a request without a body: the
// search's probe of a page and the crawl's dry run ask the rules about a
// GET, which its API checks as it checks any (an undocumented path is
// api.unknown).
func (s *Server) apiOf(req *engine.Request) engine.APIInfo {
	b := s.APIs.For(req.Host, engine.NormalizePath(req.Path))
	if b == nil || b.Spec == nil {
		return engine.APIInfo{}
	}
	res := b.Spec.Check(apiRequest(b, req))
	return engine.APIInfo{Name: b.Name, Operation: res.Operation, Unknown: res.Unknown,
		Violations: res.Violations, BodyUnchecked: res.BodyUnchecked}
}

// learnAPI learns from a request its upstream answered, for the API that
// covers it.
func (s *Server) learnAPI(rc *reqCtx) {
	in := rc.apiIn
	if rc.api == nil || in == nil {
		return
	}
	s.APIs.Learn(rc.api, &openapi.Seen{Method: in.Method, Path: in.Path, Route: cost.Template(in.Path),
		Result: rc.apiResult, Query: in.Query, ContentType: in.ContentType, HasBody: in.HasBody,
		BodyKnown: in.BodyKnown, Body: in.Body, Status: rc.req.Status, Time: time.Now()})
}

// decoded is a body without its Content-Encoding, if tempeh can take it
// off within max bytes. "deflate" is zlib, as HTTP defines it and the
// body inspector and body.text read it, else raw DEFLATE, as some clients
// send it and some frameworks read it. A body that does not decode is
// unchecked, never an empty one: its upstream may read what tempeh can't.
func decoded(raw []byte, encoding string, max int64) ([]byte, bool) {
	var zr io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return raw, true
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false
		}
		zr = gz
	case "deflate":
		if z, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
			if out, ok := readUpTo(z, max); ok {
				return out, true
			}
		}
		zr = flate.NewReader(bytes.NewReader(raw))
	default:
		return nil, false
	}
	return readUpTo(zr, max)
}

// readUpTo reads r whole if it holds at most max bytes and ends cleanly.
func readUpTo(r io.Reader, max int64) ([]byte, bool) {
	out, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil || int64(len(out)) > max {
		return nil, false
	}
	return out, true
}

// fetchDocument reads an API's OpenAPI document from the upstream that
// serves host, the way that host's requests get there.
func (s *Server) fetchDocument(ctx context.Context, host, p string) ([]byte, error) {
	c := s.routeAt(host, p) // the route a visitor's GET for it takes
	u := c.up
	if u == nil {
		return nil, errors.New("no route of " + host + " takes " + p)
	}
	if c.route != nil && c.route.strip != "" { // the upstream knows it without its prefix
		to := url.URL{Path: p}
		if !stripPrefix(&to, c.route.strip) {
			return nil, errors.New(p + " is not under " + c.route.strip)
		}
		p = to.Path
	}
	target := *u.target
	target.Path = strings.TrimSuffix(target.Path, "/") + p
	target.RawPath, target.RawQuery = "", ""
	req, err := http.NewRequestWithContext(ctx, "GET", target.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = u.sendHost(host)
	req.Header.Set("User-Agent", "tempeh openapi")
	req.Header.Set("Accept", "application/json, application/yaml;q=0.9, */*;q=0.1")
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return openapi.ReadDocument(resp)
}
