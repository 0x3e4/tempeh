package cache

import (
	"container/list"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Key is the address an answer is kept under: its Site (the host), its
// Scope (the upstream, the form asked for, the headers keyed) and the
// request's path and query as it goes upstream.
type Key struct {
	Site  string
	Scope string
	URI   string
	// Path is the visitor's path, normalized, as purges name it (the URI
	// may be another, past a route's mount).
	Path string
}

// The bounds of what is kept.
const (
	// maxVariants is how many answers one address keeps (Vary, codings);
	// another pushes out the one used least lately.
	maxVariants = 8
	// passFor is how long an address whose answer may not be kept is sent
	// straight upstream, without waiting for another request of it.
	passFor = 2 * time.Minute
	// keepForRevalidation caps how long past its time an answer with a
	// validator (ETag, Last-Modified) is kept to be asked again with.
	keepForRevalidation = 24 * time.Hour
	// entryOverhead is what an entry costs besides its header and body.
	entryOverhead = 512
)

// entry is one kept answer. Nothing in it changes once it is in the store
// (but el and used, under the store's lock): an answer asked again comes as a new
// entry.
type entry struct {
	key    Key
	status int
	header http.Header
	body   []byte

	vary     []string // the request headers it varies by
	varied   []string // what its request said in them
	encoding string   // its Content-Encoding, lower case

	received time.Time // when it came
	kept

	pass  bool      // a mark: the address answers with what is not kept
	until time.Time // dropped after this

	size int64
	el   *list.Element
	used uint64 // when it was used last, in the store's ticks (under its lock)
}

// age is how old the answer is at now (RFC 9111 4.2.3).
func (e *entry) age(now time.Time) time.Duration {
	return e.initialAge + max(now.Sub(e.received), 0)
}

// fresh reports whether the answer may be given without asking.
func (e *entry) fresh(now time.Time) bool { return e.age(now) < e.lifetime }

// staleFor is how long past its time the answer is at now.
func (e *entry) staleFor(now time.Time) time.Duration { return e.age(now) - e.lifetime }

// validators are what the upstream can be asked again with.
func (e *entry) validators() (etag, modified string) {
	return e.header.Get("ETag"), e.header.Get("Last-Modified")
}

// matches reports whether the answer is the one the request r gets: the
// headers it varies by say the same, and r takes its coding.
func (e *entry) matches(r *http.Request) bool {
	for i, name := range e.vary {
		if varyValue(r, name) != e.varied[i] {
			return false
		}
	}
	return acceptsEncoding(r, e.encoding)
}

// sameVariant reports whether two answers of one address are for the
// same requests, so the newer replaces the older.
func (e *entry) sameVariant(o *entry) bool {
	return e.pass == o.pass && e.encoding == o.encoding && slices.Equal(e.vary, o.vary) && slices.Equal(e.varied, o.varied)
}

// Store keeps answers in memory, up to a number of bytes, dropping the one
// used least lately to make room. It is safe for concurrent use.
type Store struct {
	mu        sync.Mutex
	max       int64
	maxObject int64
	used      int64
	lru       *list.List // of *entry, the one used last at the front
	keys      map[Key][]*entry
	flights   map[Key]*flight
	now       func() time.Time
	tick      uint64
	gen       uint64 // purges seen (Purge)
	entries   int    // answers kept, not counting the marks of those not kept
	// filling is what the answers being read to be kept hold now, bounded
	// by fillBudget: many large answers at once stream on instead.
	filling atomic.Int64
}

// fillBudget is the room for answers being read to be kept: a quarter of
// the store, at least one largest answer.
func (s *Store) fillBudget() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(s.max/4, s.maxObject+2*fillChunk)
}

// reserve takes n bytes of the fill budget, if there are.
func (s *Store) reserve(n int64) bool {
	if s.filling.Add(n) > s.fillBudget() {
		s.filling.Add(-n)
		return false
	}
	return true
}

// unreserve gives n bytes of the fill budget back.
func (s *Store) unreserve(n int64) { s.filling.Add(-n) }

// NewStore is a store of max bytes at most, none of whose answers'
// bodies is larger than maxObject.
func NewStore(max, maxObject int64) *Store {
	return &Store{max: max, maxObject: min(maxObject, max), lru: list.New(),
		keys: map[Key][]*entry{}, flights: map[Key]*flight{}, now: time.Now, gen: 1}
}

// Resize sets the bounds anew, dropping what no longer fits.
func (s *Store) Resize(max, maxObject int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.max, s.maxObject = max, min(maxObject, max)
	for e := s.lru.Back(); e != nil; {
		prev := e.Prev()
		if en := e.Value.(*entry); !en.pass && int64(len(en.body)) > s.maxObject {
			s.remove(en)
		}
		e = prev
	}
	for s.used > s.max {
		s.remove(s.lru.Back().Value.(*entry))
	}
}

// MaxObject is the largest body kept.
func (s *Store) MaxObject() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maxObject
}

// lookup finds the answer for r under k. pass says the address answered
// with what is not kept a little ago, and nothing kept matches r.
func (s *Store) lookup(k Key, r *http.Request) (found *entry, pass bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, e := range slices.Clone(s.keys[k]) {
		switch {
		case now.After(e.until):
			s.remove(e)
		case e.pass:
			pass = true
		case e.matches(r) && (found == nil || e.received.After(found.received)):
			found = e // the newest: an older one past its time would hide it
		}
	}
	if found != nil {
		s.tick++
		s.lru.MoveToFront(found.el)
		found.used = s.tick
		return found, false
	}
	return nil, pass
}

// put keeps e, in place of the answer for the same requests, and drops
// the address's mark of answers not kept. It keeps nothing too large.
func (s *Store) put(e *entry) {
	s.putSince(e, 0)
}

// Generation counts the purges the store has seen, from 1; putSince keeps an
// answer asked for at gen only if none came since.
func (s *Store) Generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// putSince is put for an answer asked for at gen: one a purge came after
// while it was on its way is not kept (gen 0: whenever it was asked).
func (s *Store) putSince(e *entry, gen uint64) {
	e.size = entryOverhead + int64(len(e.key.Scope)+len(e.key.URI)+len(e.key.Path)+len(e.body)) + headerSize(e.header)
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != 0 && gen != s.gen {
		return
	}
	if !e.pass && int64(len(e.body)) > s.maxObject || e.size > s.max {
		return
	}
	var keep []*entry
	for _, o := range s.keys[e.key] {
		if o.sameVariant(e) || o.pass && !e.pass {
			s.unlink(o)
			continue
		}
		keep = append(keep, o)
	}
	for !e.pass && len(keep) >= maxVariants { // the one used least lately goes
		oldest := keep[0]
		for _, o := range keep[1:] {
			if o.used < oldest.used {
				oldest = o
			}
		}
		s.unlink(oldest)
		keep = slices.DeleteFunc(keep, func(o *entry) bool { return o == oldest })
	}
	s.tick++
	e.el, e.used = s.lru.PushFront(e), s.tick
	s.used += e.size
	if !e.pass {
		s.entries++
	}
	s.keys[e.key] = append(keep, e)
	for s.used > s.max {
		s.remove(s.lru.Back().Value.(*entry))
	}
}

// markPass marks the address k as answering with what is not kept.
func (s *Store) markPass(k Key) {
	s.put(&entry{key: k, pass: true, until: s.now().Add(passFor)})
}

// drop removes e, if it is still kept.
func (s *Store) drop(e *entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.el != nil && slices.Contains(s.keys[e.key], e) {
		s.remove(e)
	}
}

// remove takes e out of the store (under the lock).
func (s *Store) remove(e *entry) {
	s.unlink(e)
	list := slices.DeleteFunc(s.keys[e.key], func(o *entry) bool { return o == e })
	if len(list) == 0 {
		delete(s.keys, e.key)
	} else {
		s.keys[e.key] = list
	}
}

// unlink takes e out of the order and the count, not out of its key's list.
func (s *Store) unlink(e *entry) {
	if e.el != nil {
		s.lru.Remove(e.el)
		s.used -= e.size
		e.el = nil
		if !e.pass {
			s.entries--
		}
	}
}

// Purge drops every answer whose address match says to, and returns how
// many addresses it dropped.
func (s *Store) Purge(match func(Key) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++ // what is on its way now was asked before it
	n := 0
	for k, list := range s.keys {
		if !match(k) {
			continue
		}
		for _, e := range list {
			s.unlink(e)
		}
		delete(s.keys, k)
		n++
	}
	return n
}

// Stats is what a store holds.
type Stats struct {
	Entries   int   `json:"entries"`
	Bytes     int64 `json:"bytes"`
	Max       int64 `json:"max"`
	MaxObject int64 `json:"max_object"`
}

// Stats says what the store holds now.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{Entries: s.entries, Bytes: s.used, Max: s.max, MaxObject: s.maxObject}
}

// flight is a request of an address on its way upstream, which others
// of the address wait for.
type flight struct {
	done chan struct{}
	// failed: the upstream did not answer, or answered with an error; set
	// before done closes.
	failed bool
}

// join makes the caller the one to ask the upstream for k (leader), or
// gives it the flight to wait for.
func (s *Store) join(k Key) (f *flight, leader bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f = s.flights[k]; f != nil {
		return f, false
	}
	f = &flight{done: make(chan struct{})}
	s.flights[k] = f
	return f, true
}

// land ends the flight for k.
func (s *Store) land(k Key, f *flight, failed bool) {
	s.mu.Lock()
	if s.flights[k] == f {
		delete(s.flights, k)
	}
	s.mu.Unlock()
	f.failed = failed
	close(f.done)
}

// headerSize is about what a header takes in memory.
func headerSize(h http.Header) int64 {
	n := 0
	for k, vs := range h {
		n += len(k) + 16
		for _, v := range vs {
			n += len(v) + 16
		}
	}
	return int64(n)
}

// hopByHop are the headers of one connection, which are never kept.
var hopByHop = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// storedHeader is the header of an answer as it is kept: without what is
// of its connection, or of its age.
func storedHeader(h http.Header) http.Header {
	out := h.Clone()
	for _, line := range h.Values("Connection") {
		for _, name := range strings.Split(line, ",") {
			out.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range hopByHop {
		out.Del(name)
	}
	out.Del("Age")
	return out
}
