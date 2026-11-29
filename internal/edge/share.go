package edge

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/page"
	"github.com/0x3e4/tempeh/internal/share"
)

// SharePath is where shared links answer: SharePath + token. It is never
// forwarded.
const SharePath = "/.tempeh/share/"

// shareImage, after SharePath, is the image a chat app shows in its preview
// of a shared link: the logo of the site's pages. It is no token.
const shareImage = "logo"

// maxShareLookups bounds the shared-link pages one client (an address, an
// IPv6 /64) opens a minute.
const maxShareLookups = 30

// serveShare answers a shared link before anything about the request is
// judged: whoever it was sent to may well be the client that was blocked.
// GET shows a button and POST counts a view and shows the report, so the
// link previews of chat apps and the mail scanners that open every link do
// not use it up. A token nobody made counts against the client like a
// blocked request.
func (s *Server) serveShare(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store, no-transform")
	h.Set("Referrer-Policy", "no-referrer") // the token is in the URL
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		h.Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peer := peerAddr(r.RemoteAddr)
	v := s.via(r, peer)
	s.dropProof(r)
	req := s.buildRequest(r, peer, v)
	client, _ := netip.ParseAddr(req.ClientIP)
	// Bans do not keep anyone from a report about them, but nobody gets
	// more than a person reading one needs: a few at a time, and
	// maxShareLookups a minute.
	if !s.inflight.acquire(client) {
		http.Error(w, "too many requests at once", http.StatusTooManyRequests)
		return
	}
	defer s.inflight.release(client)
	if s.shareRates.Add(clientKey(req.ClientIP)) > maxShareLookups {
		h.Set("Retry-After", "60")
		http.Error(w, "too many shared links opened: try again in a minute", http.StatusTooManyRequests)
		return
	}

	theme := s.theme(s.limits.Load(), r.Host)
	img, typ := theme.PreviewImage()
	token := strings.TrimPrefix(r.URL.Path, SharePath)
	if token == shareImage {
		if img == nil || r.Method == http.MethodPost {
			http.NotFound(w, r)
			return
		}
		h.Set("Content-Type", typ)
		h.Set("Cache-Control", "public, max-age=86400")
		h.Set("Content-Security-Policy", "default-src 'none'")
		if r.Method != http.MethodHead {
			_, _ = w.Write(img)
		}
		return
	}

	p := page.SharePage{Nonce: page.Nonce(), State: page.ShareGone}
	if img != nil {
		// Chat apps fetch the preview's image by an absolute address.
		p.Image = req.Scheme + "://" + r.Host + SharePath + shareImage
	}
	status := http.StatusNotFound
	if share.ValidToken(token) {
		hash := share.Hash(token)
		if r.Method == http.MethodPost {
			e, ok, err := s.Shares.View(hash)
			if err != nil {
				s.log.Warn("shared link not looked up", "err", err)
				http.Error(w, "try again in a moment", http.StatusServiceUnavailable)
				return
			}
			if ok {
				p.State, p.Report, p.Host, p.Expires, p.Left = page.ShareReport, &e.Report, e.Host, e.Expires, e.Left()
				status = http.StatusOK
				s.log.Info("shared decision viewed", logship.StreamKey, logship.StreamAudit, "actor_type", "anonymous", "audit_kind", "view",
					"share", hash[:16], "request_id", e.Event, "client", s.shown(req.ClientIP), "viewed", e.Viewed, "views", e.Views)
			}
		} else if e, ok := s.Shares.Peek(hash); ok {
			p.State, p.Host, p.Expires, p.Left = page.ShareOpen, e.Host, e.Expires, e.Left()
			status = http.StatusOK
		}
	}
	// A link guessed is held against the client; one that another site's
	// page made the browser fetch is not (crossSite).
	if site := r.Header.Get("Sec-Fetch-Site"); status == http.StatusNotFound && client.IsValid() && site != "cross-site" && site != "same-site" {
		s.Tracker.ObserveResponse(client, 0, s.cfg.State.BlockPenalty, 0, 0)
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", page.ShareCSP(p.Nonce))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_ = s.theme(s.limits.Load(), r.Host).In(r.Header.Get("Accept-Language")).RenderShare(w, p)
	}
}
