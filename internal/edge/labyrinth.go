package edge

import (
	"crypto/hmac"
	"encoding/base32"
	"encoding/binary"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/labyrinth"
	"github.com/0x3e4/tempeh/internal/stats"
)

// The labyrinth: action labyrinth answers with a page of generated
// nonsense whose links lead to more such pages, so a crawler that takes
// what it was refused spends its time and its training data on it. Pages
// are made from a seed of the host and the path, under the key every
// worker shares, so an address gives the same page on every worker and
// every time. Their links are signed: a page of the labyrinth is the only
// place they appear, so whoever asks for one follows its links and gets
// another page, from tempeh, whatever the rules say; the upstream never
// sees them, and rules see req.labyrinth.

// mazeLink is the shape of a link into the labyrinth: a word, then a slug
// of words and the link's MAC, /notes/quiet-river-walls-k3j9x2m4qa.
var mazeLink = regexp.MustCompile(`^/[a-z]{3,24}/[a-z]+(?:-[a-z]+){1,4}-[a-z2-7]{10}$`)

var mazeMAC = base32.StdEncoding.WithPadding(base32.NoPadding)

// mazeSig is the MAC of a link's path on host, as it ends the link.
func (s *Server) mazeSig(host, path string) string {
	return strings.ToLower(mazeMAC.EncodeToString(s.sign("labyrinth", []byte(host+"\x00"+path))))[:10]
}

// isMazeLink reports whether path on host is a link of the labyrinth's.
func (s *Server) isMazeLink(host, path string) bool {
	if !mazeLink.MatchString(path) {
		return false
	}
	i := strings.LastIndexByte(path, '-')
	return hmac.Equal([]byte(path[i+1:]), []byte(s.mazeSig(stats.Host(host), path[:i])))
}

// mazePage writes the page of the labyrinth for host and path, with links
// to further pages, made the same way on every worker.
func (s *Server) mazePage(w http.ResponseWriter, host, path string) error {
	host = stats.Host(host)
	seed := s.sign("labyrinth page", []byte(host+"\x00"+path))
	r := rand.New(rand.NewPCG(binary.BigEndian.Uint64(seed), binary.BigEndian.Uint64(seed[8:])))
	links := make([]labyrinth.Link, s.cfg.Labyrinth.Links)
	for i := range links {
		words := s.maze.Words(r, 2+r.IntN(3))
		p := "/" + s.maze.Words(r, 1)[0] + "/" + strings.Join(words, "-")
		links[i] = labyrinth.Link{Href: p + "-" + s.mazeSig(host, p), Text: strings.Join(words, " ")}
	}
	return s.maze.Page(w, r, links)
}

// serveLabyrinth answers a request the rules sent into the labyrinth, or
// that followed one of its links. A verified search engine is never led
// in (it gets the block), nor is a reverse proxy's auth request, which
// passes no page on. Each page is held for labyrinth.delay in a place of
// the tarpit's, and sent at once when they are all taken. It reports
// whether a page went out.
func (s *Server) serveLabyrinth(w *statusRecorder, r *http.Request, rc *reqCtx, auth bool) bool {
	req, d := rc.req, &rc.decision
	switch {
	case auth:
		d.Action, d.Reason = engine.ActionBlock, d.Reason+" (labyrinth: an auth request gets the block)"
	case req.Client.BotVerified && req.Client.Category == "search_engine":
		d.Action, d.Reason = engine.ActionBlock, d.Reason+" (labyrinth: never a verified search engine)"
	}
	if d.Action == engine.ActionBlock {
		s.Counters.Blocked.Add(1)
		s.deny(w, r, req)
		return false
	}
	if delay := s.cfg.Labyrinth.Delay; delay > 0 {
		select {
		case s.tarpit <- struct{}{}:
			t := time.NewTimer(delay)
			select {
			case <-t.C:
			case <-r.Context().Done():
				t.Stop()
				<-s.tarpit
				w.status = 499 // the crawler gave up
				return false
			}
			<-s.tarpit
		default: // every place taken: at once
		}
	}
	s.Counters.Labyrinth.Add(1)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("X-Robots-Tag", "noindex")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = s.mazePage(w, req.Host, engine.NormalizePath(req.Path))
	}
	return true
}

// intoLabyrinth sends a request for a link of the labyrinth's to it,
// whatever the rules decided but a block: no such page is anything of the
// upstream's.
func intoLabyrinth(rc *reqCtx) {
	d := &rc.decision
	if !rc.req.Labyrinth || d.Action == engine.ActionBlock || d.Action == engine.ActionLabyrinth {
		return
	}
	d.Matches = append(d.Matches, engine.Match{Rule: "labyrinth.link", Title: "followed a link only the labyrinth's pages hold",
		Source: "labyrinth", Mode: engine.ModeEnforce, Action: engine.ActionLabyrinth, Phase: engine.PhaseRequest.String()})
	d.Action, d.Reason = engine.ActionLabyrinth, "labyrinth.link"
}
