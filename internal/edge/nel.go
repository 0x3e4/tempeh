package edge

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/0x3e4/tempeh/internal/nel"
	"github.com/0x3e4/tempeh/internal/stats"
)

// answerReports takes the network error reports a browser posts to
// nel.Path: only for a host with nel on, as application/reports+json, and
// at most nel.MaxBody. Whoever sends them, they are counted and shown,
// never acted on. A browser is told 204 so it does not send them again.
func (s *Server) answerReports(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	host := stats.Host(rc.req.Host)
	lim := s.limits.Load()
	if s.NEL == nil || lim.nelFor == nil || !lim.nelFor(host) || rc.req.Scheme != "https" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		h.Set("Allow", http.MethodPost)
		http.Error(w, "reports are posted", http.StatusMethodNotAllowed)
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/reports+json" {
		s.NEL.Refused.Add(1)
		http.Error(w, "application/reports+json, please", http.StatusUnsupportedMediaType)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, nel.MaxBody))
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		s.NEL.Refused.Add(1)
		http.Error(w, "too many reports at once", http.StatusRequestEntityTooLarge)
		return
	case err != nil:
		http.Error(w, "the reports did not arrive", http.StatusBadRequest)
		return
	}
	if _, err := s.NEL.Take(r.Context(), data, host, s.shown(rc.req.ClientIP), s.Events.RedactURL, time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
