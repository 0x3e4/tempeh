package edge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/robots"
	"github.com/0x3e4/tempeh/internal/stats"
)

// A host's own robots.txt (robots.hosts, docs "Your own robots.txt
// lines"): tempeh answers GET /robots.txt itself, once the rules let the
// request through, with the upstream's file and the lines added after it,
// or with its own lines alone. The bots are held to that same file
// (checkRobots) and the search crawls by it (CrawlGet).

// RobotsPath is where a crawler asks for a site's robots.txt.
const RobotsPath = "/robots.txt"

// robotsMaxAge is how long a cache in front (a CDN) may keep tempeh's
// answer: a change made on the dashboard is out within it.
const robotsMaxAge = 5 * time.Minute

// RobotsFetched is what the upstream answered for its robots.txt.
type RobotsFetched struct {
	// Status is the upstream's HTTP status; 0 where it did not answer.
	Status int `json:"status"`
	// Body is its file (a 2xx's), up to robots.MaxSize.
	Body []byte `json:"-"`
	// Error says why there is no answer, or why its body is unread.
	Error string `json:"error,omitempty"`
}

// RobotsServed is the robots.txt tempeh answers for a host of
// robots.hosts.
type RobotsServed struct {
	// Status is 200, or 503 where the upstream's file could not be read
	// (add): a crawler then takes nothing as allowed, as RFC 9309 has it.
	Status int    `json:"status"`
	Body   []byte `json:"-"`
	// Cut: the upstream's file was cut at the end of a line, so the lines
	// added fit within what crawlers read.
	Cut bool `json:"cut,omitempty"`
}

// robotsFor is the entry of robots.hosts for host, as the configuration
// in effect has it.
func (s *Server) robotsFor(host string) (config.RobotsHost, bool) {
	if l := s.limits.Load(); l != nil && l.robotsFor != nil {
		return l.robotsFor(host)
	}
	return config.RobotsHost{}, false
}

// fetchRobots reads robots.txt of host from u, the upstream of a route
// that takes strip off, as a crawler's GET of it through that route gets
// it (the upstream's own path, X-Forwarded-Proto: https), following no
// redirect.
func fetchRobots(ctx context.Context, u *upstream, strip, host string) RobotsFetched {
	if u == nil {
		return RobotsFetched{Status: http.StatusNotFound} // no route takes it: a visitor gets 404
	}
	resp, err := routeGet(ctx, u, strip, host, RobotsPath, "", "tempeh robots.txt check", "text/plain, */*;q=0.5")
	if err != nil {
		return RobotsFetched{Error: err.Error()}
	}
	defer resp.Body.Close()
	out := RobotsFetched{Status: resp.StatusCode}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if out.Body, err = cutBody(resp.Body, resp.Header.Get("Content-Encoding"), robots.MaxSize); err != nil {
			out.Error = err.Error()
		}
	}
	return out
}

// composeRobots is what tempeh answers for an entry, given what the
// upstream answered (only read for add).
func composeRobots(e config.RobotsHost, up RobotsFetched) RobotsServed {
	if e.Mode == config.RobotsReplace {
		return RobotsServed{Status: http.StatusOK, Body: []byte(e.Text)}
	}
	switch {
	case up.Error != "" || up.Status < 200 || up.Status >= 500 || up.Status >= 300 && up.Status < 400:
		// Unknown: the lines alone would allow what the site's own file
		// may forbid.
		return RobotsServed{Status: http.StatusServiceUnavailable}
	case up.Status >= 400: // no file: no rules but the lines
		body, _ := robots.Compose(nil, e.Text)
		return RobotsServed{Status: http.StatusOK, Body: body}
	}
	body, cut := robots.Compose(up.Body, e.Text)
	return RobotsServed{Status: http.StatusOK, Body: body, Cut: cut}
}

// ownRobots is the robots.txt tempeh answers under key (robotsKey), the
// upstream asked where the entry adds to its file; false where the host
// has no entry of robots.hosts.
func (s *Server) ownRobots(ctx context.Context, key string) (RobotsServed, bool) {
	host, u, strip := s.robotsUpstream(key)
	e, ok := s.robotsFor(host)
	if !ok {
		return RobotsServed{}, false
	}
	var up RobotsFetched
	if e.Mode == config.RobotsAdd {
		up = fetchRobots(ctx, u, strip, host)
	}
	return composeRobots(e, up), true
}

// robotsFile is the cache's fetch: a host's own robots.txt where
// robots.hosts has it, else the upstream's, fetched the same way.
func (s *Server) robotsFile(ctx context.Context, key string) (*robots.File, error) {
	if own, ok := s.ownRobots(ctx, key); ok {
		if own.Status != http.StatusOK {
			return nil, errRobotsUnknown // unknown: no bot held to a guess
		}
		return robots.Parse(own.Body), nil
	}
	host, u, strip := s.robotsUpstream(key)
	up := fetchRobots(ctx, u, strip, host)
	switch {
	case up.Error != "":
		return nil, robotsUnknown(up.Error)
	case up.Status >= 200 && up.Status < 300:
		return robots.Parse(up.Body), nil
	case up.Status >= 400 && up.Status < 500:
		return &robots.File{}, nil // no file: no rules (RFC 9309)
	}
	// 5xx: unknown; a redirect is not followed and leaves it unknown too.
	return nil, robotsUnknown("HTTP " + strconv.Itoa(up.Status))
}

// robotsUnknown says why a host's robots.txt is unknown.
type robotsUnknown string

func (e robotsUnknown) Error() string { return "robots.txt: " + string(e) }

var errRobotsUnknown error = robotsUnknown("the upstream's file could not be read")

// servesRobots reports whether tempeh answers r itself as host's
// robots.txt: a GET or HEAD of it on a host of robots.hosts.
func (s *Server) servesRobots(r *http.Request, host string) bool {
	if r.URL.Path != RobotsPath || r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	_, ok := s.robotsFor(host)
	return ok
}

// answerRobots answers the robots.txt of rc's host, for the route its own
// GET of it takes (a route for some user agents may serve another file).
func (s *Server) answerRobots(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	key := s.robotsKey(stats.Host(rc.req.Host), rc.req)
	a := s.robotsAnswers.get(key, func() robotsAnswer {
		// tempeh's own fetch, not the first asker's: the others wait for
		// it, and its timings are not that visitor's.
		ctx, cancel := context.WithTimeout(context.Background(), robotsFetchTimeout)
		defer cancel()
		own, ok := s.ownRobots(ctx, key)
		a := robotsAnswer{served: own, ok: ok && own.Status == http.StatusOK}
		if a.ok {
			sum := sha256.Sum256(own.Body)
			a.etag = `"` + hex.EncodeToString(sum[:12]) + `"`
		}
		return a
	})
	h := w.Header()
	if !a.ok {
		h.Set("Retry-After", "60")
		http.Error(w, "robots.txt is not available right now", http.StatusServiceUnavailable)
		return
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "max-age="+strconv.Itoa(int(robotsMaxAge/time.Second)))
	h.Set("ETag", a.etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(a.served.Body))
}

// robotsKeep is how long tempeh keeps its answer for a host's robots.txt:
// within it, crawlers asking again cost the upstream nothing.
const robotsKeep = time.Minute

// robotsFetchTimeout bounds the fetch of the upstream's file for an
// answer, the upstream client's own timeout aside.
const robotsFetchTimeout = 20 * time.Second

// robotsKeepMax and robotsKeepBytes bound the answers kept, in number and
// in the bytes of their files (a *.domain entry has one per name asked
// for); past them an answer is made and not kept.
const (
	robotsKeepMax   = 4 * config.MaxRobotsHosts
	robotsKeepBytes = 16 << 20
)

// robotsAnswer is what tempeh answers for a robots.txt: ok with the file
// and its ETag, or not (503).
type robotsAnswer struct {
	served RobotsServed
	ok     bool
	etag   string
}

// robotsAnswers keeps answers by robotsKey for robotsKeep, made once for
// all who ask at the same time; reset drops them (a reload that changes
// robots.hosts), and one being made then is not kept.
type robotsAnswers struct {
	mu    sync.Mutex
	m     map[string]*robotsKept
	bytes int       // of the files kept
	swept time.Time // the last look for answers past robotsKeep
}

type robotsKept struct {
	done   chan struct{} // closed once answer and at are set
	answer robotsAnswer
	at     time.Time
	size   int // counted in bytes while kept; 0 while being made
}

// get is the answer kept under key, made with build where none is fresh.
func (a *robotsAnswers) get(key string, build func() robotsAnswer) robotsAnswer {
	a.mu.Lock()
	if k := a.m[key]; k != nil {
		select {
		case <-k.done:
			if time.Since(k.at) < robotsKeep {
				a.mu.Unlock()
				return k.answer
			}
			a.drop(key, k)
		default: // being made: wait for it
			a.mu.Unlock()
			<-k.done
			return k.answer
		}
	}
	if a.m == nil {
		a.m = map[string]*robotsKept{}
	}
	if len(a.m) >= robotsKeepMax {
		a.sweep()
		if len(a.m) >= robotsKeepMax {
			a.mu.Unlock()
			return build()
		}
	}
	k := &robotsKept{done: make(chan struct{})}
	a.m[key] = k
	a.mu.Unlock()
	defer func() {
		// Also where build panics: no one waits forever, and the answer
		// kept, with no time, is made again at the next ask.
		close(k.done)
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.m[key] != k { // reset meanwhile
			return
		}
		size := len(k.answer.served.Body)
		if a.bytes+size > robotsKeepBytes {
			a.sweep()
		}
		if a.bytes+size > robotsKeepBytes {
			delete(a.m, key) // answered, not kept
			return
		}
		k.size = size
		a.bytes += size
	}()
	k.answer, k.at = build(), time.Now()
	return k.answer
}

// drop takes k, kept under key, out; a.mu is held.
func (a *robotsAnswers) drop(key string, k *robotsKept) {
	a.bytes -= k.size
	delete(a.m, key)
}

// sweep drops the answers past robotsKeep, at most once a second: a full
// store is not scanned for every request; a.mu is held.
func (a *robotsAnswers) sweep() {
	now := time.Now()
	if now.Sub(a.swept) < time.Second {
		return
	}
	a.swept = now
	for key, k := range a.m {
		select {
		case <-k.done:
			if now.Sub(k.at) >= robotsKeep {
				a.drop(key, k)
			}
		default:
		}
	}
}

// reset drops every answer kept.
func (a *robotsAnswers) reset() {
	a.mu.Lock()
	a.m, a.bytes = nil, 0
	a.mu.Unlock()
}

// RobotsView is a host's robots.txt as the dashboard shows it: the
// upstream's own file, and what tempeh answers with the entry given (nil:
// the one in effect).
type RobotsView struct {
	Host     string             `json:"host"`
	Entry    *config.RobotsHost `json:"entry"` // nil: none, the upstream's file goes out as it is
	Upstream RobotsFetched      `json:"upstream"`
	Served   *RobotsServed      `json:"served"` // nil without an entry
}

// ViewRobots reads host's robots.txt from the upstream a visitor's GET of
// it reaches, and what tempeh answers with entry (nil: the one in effect).
func (s *Server) ViewRobots(ctx context.Context, host string, entry *config.RobotsHost) RobotsView {
	host, u, strip := s.robotsUpstream(host)
	v := RobotsView{Host: host, Upstream: fetchRobots(ctx, u, strip, host)}
	if entry == nil {
		if e, ok := s.robotsFor(host); ok {
			entry = &e
		}
	}
	if entry != nil {
		e := *entry
		e.Text = config.RobotsLines(e.Text)
		served := composeRobots(e, v.Upstream)
		v.Entry, v.Served = &e, &served
	}
	return v
}
