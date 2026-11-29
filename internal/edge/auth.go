package edge

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// With auth.enabled, a reverse proxy that forwards requests itself asks
// tempeh about each one at AuthPath (nginx auth_request, Traefik
// forwardAuth, Caddy forward_auth) and gets 200 to let it through or 403
// with the page to show. nginx drops the body of that answer, so the answer
// carries a ticket, and the proxy fetches the page with it from PagePath.
const (
	AuthPath = "/.tempeh/auth"
	PagePath = "/.tempeh/page"

	pageTicketHeader = "X-Tempeh-Page"
	// A page ticket is: expiry (8), page (1: 'c' challenge, 'b' blocked),
	// request id (8), MAC. It lives as long as the proxy needs to ask.
	pageTicketSize = 8 + 1 + 8 + 1 // expiry, kind, request id, proof-of-work bits
	pageTicketTTL  = time.Minute
)

var methodToken = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

// fromProxy rebuilds the request a reverse proxy asks about from its
// X-Forwarded-Method, X-Forwarded-Uri and X-Forwarded-Host headers. The
// other headers are the request's own; its body is not sent.
func fromProxy(r *http.Request) (*http.Request, error) {
	method, uri := r.Header.Get("X-Forwarded-Method"), r.Header.Get("X-Forwarded-Uri")
	if method == "" || uri == "" {
		return nil, errors.New("X-Forwarded-Method and X-Forwarded-Uri must name the request")
	}
	if len(method) > maxMethodLen || !methodToken.MatchString(method) {
		return nil, errors.New("X-Forwarded-Method is not a method")
	}
	u, err := url.ParseRequestURI(uri)
	if err != nil || !strings.HasPrefix(uri, "/") {
		return nil, errors.New("X-Forwarded-Uri is not a path")
	}
	out := r.Clone(r.Context())
	out.Method, out.URL, out.RequestURI = method, u, uri
	if host := r.Header.Get("X-Forwarded-Host"); host != "" {
		out.Host = host
	}
	out.Body, out.ContentLength = http.NoBody, 0
	for _, k := range []string{"X-Forwarded-Method", "X-Forwarded-Uri", "X-Forwarded-Host", "Content-Length", pageTicketHeader} {
		out.Header.Del(k)
	}
	return out, nil
}

// askedByProxy answers what a reverse proxy sends to AuthPath and PagePath
// itself, or returns the request it asks about, to judge like any other.
func (s *Server) askedByProxy(w http.ResponseWriter, r *http.Request) *http.Request {
	w.Header().Set("Cache-Control", "no-store")
	// Your own proxy asks, never a named proxy's range (cloudflare): anyone
	// can open a connection from those, and ask about any visitor.
	if !s.cfg.ProxyProtocolPeer(peerAddr(r.RemoteAddr)) {
		http.Error(w, "only an address of trusted_proxies may ask (not a range named there, such as cloudflare)", http.StatusForbidden)
		return nil
	}
	orig, err := fromProxy(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil
	}
	switch {
	case r.URL.Path == PagePath:
		s.servePage(w, orig, r.Header.Get(pageTicketHeader))
		return nil
	case challengeAnswer(orig.Method, orig.RequestURI):
		// The challenge's answers, routed through the check as well: they
		// are judged when they get here themselves.
		w.WriteHeader(http.StatusOK)
		return nil
	}
	return orig
}

// challengeAnswer reports whether a request, as the client sent it, is an
// answer to a challenge: a POST of the proof of work, or the wait's GET
// with nothing but its wait and to. Only that exact spelling passes
// unjudged, for the proxy to send on to tempeh: the proxy and the app
// behind it resolve "/.tempeh/../admin" or "/.tempeh/%2e%2e/admin" to
// /admin, and a proxy that sends /.tempeh/ to the app by mistake would
// hand it any query unjudged, so anything else is judged like the request
// it is.
func challengeAnswer(method, uri string) bool {
	p, query, _ := strings.Cut(uri, "?")
	if p != ChallengePath {
		return false
	}
	if method == http.MethodPost {
		return query == ""
	}
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	q, err := url.ParseQuery(query)
	if err != nil || len(q) != 2 || len(q["wait"]) != 1 || len(q["to"]) != 1 {
		return false
	}
	return true
}

// pageTicket is the ticket for the page a refused request gets.
func (s *Server) pageTicket(req *engine.Request, challenge bool, difficulty int) string {
	data := make([]byte, pageTicketSize)
	binary.BigEndian.PutUint64(data, uint64(time.Now().Add(pageTicketTTL).Unix()))
	data[8] = 'b'
	if challenge {
		data[8] = 'c'
	}
	_, _ = hex.Decode(data[9:], []byte(req.ID))
	data[17] = byte(difficulty)
	return s.seal("page", data)
}

// servePage renders the page a ticket names, for the request the proxy
// sends along: the challenge is issued to that client, the blocked page
// shows the reference of the refused request.
func (s *Server) servePage(w http.ResponseWriter, r *http.Request, ticket string) {
	data, ok := s.open("page", ticket, pageTicketSize)
	if !ok || time.Now().Unix() > int64(binary.BigEndian.Uint64(data)) {
		http.Error(w, "no valid page ticket", http.StatusForbidden)
		return
	}
	peer := peerAddr(r.RemoteAddr)
	v := s.via(r, peer)
	s.dropProof(r)
	req := s.buildRequest(r, peer, v)
	req.ID = hex.EncodeToString(data[9:17])
	if data[8] == 'c' {
		s.challenge(w, r, req, int(data[17]), false) // a proxy passes no 401 on: no Privacy Pass
	} else {
		s.deny(w, r, req)
	}
}

// authAllow answers the proxy that the request may go on, with what tempeh
// would have told the upstream.
func (s *Server) authAllow(w http.ResponseWriter, rc *reqCtx) {
	h := w.Header()
	h.Set("X-Tempeh-Request-Id", rc.req.ID)
	h.Set("X-Tempeh-Score", strconv.Itoa(rc.decision.Score))
	h.Set("X-Tempeh-Category", rc.req.Client.Category)
	if rc.req.TLS.JA4 != "" {
		h.Set("X-Tempeh-JA4", rc.req.TLS.JA4)
	}
	w.WriteHeader(http.StatusOK)
}
