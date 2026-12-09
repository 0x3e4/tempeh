package edge

import (
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/cache"
	"github.com/0x3e4/tempeh/internal/room"
)

// pacedFor is how long tempeh may wait for a visitor's body before the
// request gives no time to the host's load nor to the route's learned
// cost: past it, how long the upstream took is the visitor's pace as
// much as the upstream's, whichever way one counts it.
const pacedFor = 50 * time.Millisecond

// pacedBody is a request's body as the upstream takes it. It keeps how
// long tempeh waited for the visitor to send it, and takes the request
// out of the host's load meanwhile: a visitor that uploads slowly, or
// stops halfway, is not at the upstream (waiting_room.auto).
// roundTripWithin pauses its wait the same way.
type pacedBody struct {
	io.ReadCloser
	flight *room.Flight

	mu      sync.Mutex
	total   time.Duration // waited on reads that came back
	pending time.Time     // the start of a read not back yet
	started bool          // the upstream began to take it
	ended   bool          // a read came back with the body's end, or an error
}

func (b *pacedBody) Read(p []byte) (int, error) {
	start := time.Now()
	b.mu.Lock()
	b.pending, b.started = start, true
	b.mu.Unlock()
	b.flight.Away()
	n, err := b.ReadCloser.Read(p)
	b.flight.Back()
	b.mu.Lock()
	b.total += time.Since(start)
	b.pending = time.Time{}
	b.ended = b.ended || err != nil
	b.mu.Unlock()
	return n, err
}

// waited is how long tempeh had waited for the visitor's body at at, a
// read still pending included; 0 for none.
func (b *pacedBody) waited(at time.Time) time.Duration {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	w := b.total
	if !b.pending.IsZero() && at.After(b.pending) {
		w += at.Sub(b.pending)
	}
	return w
}

// open reports a body the upstream began to take and has not all of.
func (b *pacedBody) open() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.started && !b.ended
}

// measureAnswer sets what the upstream took to answer: from sent to
// answered, less what tempeh waited for the visitor's body meanwhile
// (ttfb, for the event and the statistics), and whether the visitor had
// a part in it (paced): an answer that began before all of the body
// came, or after a wait on it past pacedFor. A paced request gives the
// host's load and the route's cost no time, so that no visitor's pace
// raises the measure (opening the waiting room for everyone) or lowers
// it (an upstream at work while the body was held back looks fast).
func (rc *reqCtx) measureAnswer(sent, answered time.Time) {
	wall := answered.Sub(sent)
	waited := rc.visitor.waited(answered)
	rc.wall = max(wall, time.Nanosecond)
	rc.ttfb = max(wall-waited, time.Nanosecond)
	rc.early = rc.visitor.open()
	rc.paced = rc.early || waited > pacedFor
}

// loadTTFB is the time to the first byte the host's load and the route's
// cost take of the request: 0 for none to go by (paced), and below 0 for
// no answer of the upstream's at all, not counted. That is one the cache
// gave without it, one the client ended (it went, its body broke off or
// was refused), and one that came while the body was still awaited: an
// upstream that sheds load answers 503 without reading, and a client
// holding its body open would count as an answer that did not fail,
// thinning the share of those that did (waiting_room.auto errors).
func (rc *reqCtx) loadTTFB() time.Duration {
	switch {
	case rc.servedFromCache() && rc.cache.Outcome != cache.Stale, rc.clientEnded, rc.early:
		return -1
	case rc.paced:
		return 0
	}
	return rc.ttfb
}

// endFlight ends the request's count in the host's load, once.
func (rc *reqCtx) endFlight() {
	rc.flight.Done(rc.loadTTFB(), rc.upstreamBad, time.Now())
}

// flightEnd is a ResponseWriter for tempeh's own answer in place of the
// upstream's (an error page): the request leaves the host's load before
// the first byte, which goes at the client's pace.
type flightEnd struct {
	http.ResponseWriter
	rc *reqCtx
}

func (f flightEnd) WriteHeader(code int) {
	f.rc.endFlight()
	f.ResponseWriter.WriteHeader(code)
}

func (f flightEnd) Write(b []byte) (int, error) {
	f.rc.endFlight()
	return f.ResponseWriter.Write(b)
}

func (f flightEnd) Unwrap() http.ResponseWriter { return f.ResponseWriter }
