package edge

import (
	"crypto/hmac"
	"encoding/binary"
	"net/http"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
)

// The visitor cookie tells a client that comes back from one that doesn't.
// A browser keeps it and sends it with its next requests; a scraper that
// takes every request through another address, or keeps no cookies, never
// shows a valid one. It is: when it was issued (8), binding (16), MAC. It
// holds no id: two visitors in one network with the same browser get the
// same binding.
const (
	visitorCookie = "tempeh_visit" // the default name, visitor_cookie.name
	visitorSize   = 8 + 16
)

// visitorAge is the visitor cookie's lifetime, or 0 when it is off.
func visitorAge(cfg *config.Config) time.Duration {
	if !cfg.VisitorCookie.Enabled {
		return 0
	}
	return cfg.VisitorCookie.MaxAge
}

// returning reports whether the request carries a visitor cookie that
// tempeh gave this client (its network, TLS fingerprint, User-Agent and
// host) within the cookie's lifetime.
func (s *Server) returning(r *http.Request, req *engine.Request, now time.Time) bool {
	lim := s.limits.Load()
	age := lim.visitor
	if age == 0 {
		return false
	}
	c, err := r.Cookie(lim.visitorName)
	if err != nil {
		return false
	}
	data, ok := s.open("visit", c.Value, visitorSize)
	if !ok {
		return false
	}
	issued := time.Unix(int64(binary.BigEndian.Uint64(data)), 0)
	if issued.After(now.Add(time.Minute)) || now.Sub(issued) > age {
		return false
	}
	return hmac.Equal(data[8:], binding(req))
}

// visitorToken seals a visitor cookie for the client of req.
func (s *Server) visitorToken(req *engine.Request, now time.Time) string {
	data := make([]byte, visitorSize)
	binary.BigEndian.PutUint64(data, uint64(now.Unix()))
	copy(data[8:], binding(req))
	return s.seal("visit", data)
}

// sharedCacheable reports whether a cache in front of tempeh (a CDN) may
// store the response for everyone. Those get no visitor cookie: most
// caches don't store a response that sets one, and the page would no
// longer be cached.
func sharedCacheable(h http.Header) bool {
	for _, v := range h.Values("Cache-Control") {
		for _, d := range strings.Split(v, ",") {
			name, _, _ := strings.Cut(strings.TrimSpace(d), "=")
			if strings.EqualFold(name, "public") || strings.EqualFold(name, "s-maxage") {
				return true
			}
		}
	}
	return false
}

// setVisitor adds the visitor cookie, called name, to a response.
func setVisitor(h http.Header, name, token string, secure bool, age time.Duration) {
	c := &http.Cookie{Name: name, Value: token, Path: "/", MaxAge: int(age / time.Second),
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode}
	h.Add("Set-Cookie", c.String())
}
