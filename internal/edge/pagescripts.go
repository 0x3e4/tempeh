package edge

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/onion"
	"github.com/0x3e4/tempeh/internal/pagescripts"
	"github.com/0x3e4/tempeh/internal/stats"
)

// answerScripts takes the reports a browser posts to pagescripts.Path of
// the scripts a page ran and the addresses it sent requests to: only for
// a host with page_scripts on, as application/csp-report, and at most
// pagescripts.MaxBody. Whoever sends them, they are counted and listed,
// never acted on but by an alert. A browser is told 204 either way.
func (s *Server) answerScripts(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	host := stats.Host(rc.req.Host)
	lim := s.limits.Load()
	if s.PageScripts == nil || lim.scriptsFor == nil || !lim.scriptsFor(host) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		h.Set("Allow", http.MethodPost)
		http.Error(w, "reports are posted", http.StatusMethodNotAllowed)
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/csp-report" && mt != "application/json" {
		s.PageScripts.Refused.Add(1)
		http.Error(w, "application/csp-report, please", http.StatusUnsupportedMediaType)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, pagescripts.MaxBody))
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		s.PageScripts.Refused.Add(1)
		http.Error(w, "the report is too big", http.StatusRequestEntityTooLarge)
		return
	case err != nil:
		http.Error(w, "the report did not arrive", http.StatusBadRequest)
		return
	}
	if _, err := s.PageScripts.Take(data, host, reporterNetwork(rc.req), clientKey(rc.req.ClientIP), time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// reporterNetwork is the network a report counts for: the client's /24 or
// /64. Every onion visitor is one, or a client with many circuits would be
// many networks.
func reporterNetwork(req *engine.Request) string {
	if req.Client.Onion {
		return "onion"
	}
	a, err := netip.ParseAddr(req.ClientIP)
	if err != nil {
		return req.ClientIP
	}
	a = a.Unmap()
	bits := 64
	if a.Is4() {
		bits = 24
	}
	return onion.Prefix(a, bits).String()
}
