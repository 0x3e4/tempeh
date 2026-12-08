// Package lookup asks a service what it knows of the addresses tempeh
// finds suspicious, for rules to read. A Service says how to ask and how to
// read the answer; the Client does the rest, the same for every service.
//
// A request never waits for a lookup. A client whose answer could still
// matter is put in a queue, the most suspicious first; a worker looks it up
// in the background, at most once a second and within a daily limit, and
// keeps the answer. Where the service says in each answer how many lookups
// the key has left and until when (X-RateLimit headers), tempeh spreads them
// over that time and stops when they are used up, rather than spend a
// week's allowance in an hour. With cluster.redis the answers, the counts
// and the pace are shared, so the workers ask once between them. Only
// public addresses are sent: never a private one, a Tor circuit or a
// pseudonym.
package lookup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/onion"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// Options configure a service's lookups. The key is set on the dashboard
// (kept as a secret) or with the service's variable, never in tempeh.yaml.
type Options struct {
	Enabled bool `yaml:"enabled"`
	// DailyLimit is how many addresses are looked up a day (UTC), by all
	// workers together with cluster.redis. The service's own allowance,
	// which its answers tell, is kept to as well.
	DailyLimit int `yaml:"daily_limit"`
	// Cache is how long an answer is kept.
	Cache time.Duration `yaml:"cache"`
	// MinScore: a client scored this much is looked up even when it was
	// let through; one blocked, challenged or tarpitted always is.
	MinScore int    `yaml:"min_score"`
	Key      string `yaml:"-"`
	// Endpoint replaces the service's address, for tests; never from a file.
	Endpoint string `yaml:"-"`
}

// Shared is where workers keep what they share (cluster.redis); nil alone.
type Shared interface {
	Get(ctx context.Context, name string) (string, error)
	PutFor(ctx context.Context, name, value string, ttl time.Duration) error
	Incr(ctx context.Context, name string, ttl time.Duration) (int64, error)
}

// Service is what a Client needs to know of one service.
type Service[A any] struct {
	// ID names what workers share in Redis (<id>:<address>, <id>:day:...)
	// and starts errors and log lines; Title names the service for people.
	ID, Title string
	// Cache is the answers' lifetime when Options leave it out.
	Cache time.Duration
	// Request is the request for addr, with the key from o if any.
	Request func(ctx context.Context, addr netip.Addr, o *Options) (*http.Request, error)
	// Read reads an answer: status is 200, or one of NotFound (404 when it
	// names none) for an address the service never saw, which counts
	// against its allowance too. o carries the key, which an answer must
	// not echo.
	Read     func(status int, body []byte, o *Options) (*A, error)
	NotFound []int
	// IPv4Only: the service knows no IPv6 address; none is asked about.
	IPv4Only bool
	// Transport carries the requests; nil is Go's default.
	Transport http.RoundTripper
	// Decoded puts an answer another worker shared (JSON, through Redis)
	// back into its types; nil leaves it as decoded.
	Decoded func(*A)
	// Usable reports whether a shared answer is in this service's shape; one
	// that is not (kept by an older version, as GreyNoise's own lookups
	// kept theirs under the same names) is asked again. nil takes any.
	Usable func(*A) bool
}

// lookable reports whether addr may go to this service.
func (s Service[A]) lookable(addr netip.Addr) bool {
	return Lookable(addr) && (!s.IPv4Only || addr.Unmap().Is4())
}

func (s Service[A]) notFound(status int) bool {
	if len(s.NotFound) == 0 {
		return status == http.StatusNotFound
	}
	return slices.Contains(s.NotFound, status)
}

const (
	maxCached  = 50_000
	maxQueue   = 1024
	maxBody    = 64 << 10
	gap        = time.Second    // between two lookups
	maxWait    = time.Hour      // a client waiting longer is dropped: it went quiet
	maxSpacing = 24 * time.Hour // the pace never waits longer than this between two
	maxReset   = 32 * 24 * time.Hour
)

// entry is an answer and when it was had; its JSON is what workers share.
type entry[A any] struct {
	R  A         `json:"r"`
	At time.Time `json:"at"`
}

// want is a client waiting to be looked up: the highest score its requests
// had, and how many of them there were meanwhile.
type want struct {
	score int
	hits  int
	since time.Time
}

func (w want) before(o want) bool {
	if w.score != o.score {
		return w.score > o.score
	}
	if w.hits != o.hits {
		return w.hits > o.hits
	}
	return w.since.Before(o.since)
}

// Allowance is what the service said the key has left: its X-RateLimit
// headers, as of the last answer.
type Allowance struct {
	Limit     int       `json:"limit"`
	Remaining int       `json:"remaining"`
	Reset     time.Time `json:"reset"`
	Seen      time.Time `json:"seen"`
}

// Client looks addresses up and keeps the answers. A nil Client looks
// nothing up and knows nothing.
type Client[A any] struct {
	svc    Service[A]
	opt    atomic.Pointer[Options]
	shared Shared
	http   *http.Client
	log    *slog.Logger
	now    func() time.Time

	wake    chan struct{}
	mu      sync.Mutex
	cache   map[netip.Addr]entry[A]
	order   []netip.Addr // oldest first, to drop when full
	pending map[netip.Addr]want
	worst   netip.Addr // of pending, when it is full: checked in O(1) on a request's path
	busy    netip.Addr // being looked up now
	nextAt  time.Time  // the pace, without cluster.redis

	day       atomic.Value // string: the UTC day the counts are of
	lookups   atomic.Int64 // this day's, as last counted
	full      atomic.Bool  // the daily limit is reached today
	paused    atomic.Int64 // unix nanoseconds until which the service's allowance is used up
	allowance atomic.Pointer[Allowance]
	Looked    atomic.Uint64
	Dropped   atomic.Uint64 // the queue was full of more suspicious clients
	Skipped   atomic.Uint64 // not queued: the answer would change nothing
	lastErr   atomic.Pointer[Failure]
	lastAt    atomic.Int64 // unix nanoseconds of the last lookup that worked
}

// Failure is the last lookup that did not work.
type Failure struct {
	At  time.Time `json:"at"`
	Err string    `json:"err"`
}

// New makes a client for svc; shared may be nil.
func New[A any](svc Service[A], opt Options, shared Shared, log *slog.Logger) *Client[A] {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := &Client[A]{svc: svc, shared: shared, log: log, now: time.Now,
		http: &http.Client{Timeout: 15 * time.Second, Transport: tlslink.Transport(tlslink.Lookup, svc.Transport), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		wake: make(chan struct{}, 1), cache: map[netip.Addr]entry[A]{}, pending: map[netip.Addr]want{}}
	c.day.Store("")
	c.Configure(opt)
	return c
}

// SetNow replaces the clock, for tests only: before Run, never while it runs.
func (c *Client[A]) SetNow(now func() time.Time) { c.now = now }

// Configure takes up new options; the queue and the answers stay.
func (c *Client[A]) Configure(opt Options) {
	if c == nil {
		return
	}
	if opt.DailyLimit < 0 {
		opt.DailyLimit = 0
	}
	if opt.Cache <= 0 {
		opt.Cache = c.svc.Cache
	}
	if opt.Endpoint != "" {
		c.http.Transport = http.DefaultTransport // tests: a server on this machine, which a public-only dialer refuses
	}
	if old := c.opt.Load(); old != nil && old.Key != opt.Key {
		// Another key has another allowance.
		c.allowance.Store(nil)
		c.paused.Store(0)
	}
	if old := c.opt.Load(); old != nil && old.DailyLimit != opt.DailyLimit {
		c.full.Store(false) // count() weighs today's lookups against the new limit
	}
	c.opt.Store(&opt)
}

// Options are the options in use.
func (c *Client[A]) Options() Options {
	if c == nil {
		return Options{}
	}
	return *c.opt.Load()
}

// Lookable reports whether addr is one a service may be asked about: a
// public unicast address, not a Tor circuit, without a zone (one would
// go into the request as written).
func Lookable(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsValid() && addr.Zone() == "" && addr.IsGlobalUnicast() && !addr.IsPrivate() && !onion.Circuit(addr) &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(addr) // carrier-grade NAT
}

// Known is what is known of addr, nil if it was not looked up (or the
// answer is older than the cache keeps them). It takes no network trip.
func (c *Client[A]) Known(addr netip.Addr) *A {
	if c == nil || !c.opt.Load().Enabled {
		return nil
	}
	addr = addr.Unmap()
	c.mu.Lock()
	e, ok := c.cache[addr]
	c.mu.Unlock()
	if !ok || c.now().Sub(e.At) > c.opt.Load().Cache {
		return nil
	}
	r := e.R
	return &r
}

// Wants reports whether Consider would queue addr: the service is on, the
// client is suspicious enough, the address is one it may be asked about,
// the allowance is not used up and no fresh answer is kept. It takes no
// network trip; the edge asks it first, so a request that would not be
// looked up costs no more than this.
func (c *Client[A]) Wants(addr netip.Addr, score int, acted bool) bool {
	if c == nil {
		return false
	}
	o := c.opt.Load()
	if !o.Enabled || (!acted && (o.MinScore <= 0 || score < o.MinScore)) || !c.svc.lookable(addr) {
		return false
	}
	now := c.now()
	if now.UnixNano() < c.paused.Load() {
		return false
	}
	addr = addr.Unmap()
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.cache[addr]
	return !(ok && now.Sub(e.At) <= o.Cache) && addr != c.busy
}

// Skip counts a suspicious client left out because its answer would change
// nothing: it was blocked outright, banned, is on the service's list
// already, or is a bot whose identity was confirmed. Callers count only
// a client Wants.
func (c *Client[A]) Skip() {
	if c != nil && c.opt.Load().Enabled {
		c.Skipped.Add(1)
	}
}

// Consider queues addr for a lookup when the decision on its request makes
// it worth one: blocked, challenged, tarpitted, or scored min_score. It
// never waits. A full queue keeps the most suspicious clients.
func (c *Client[A]) Consider(addr netip.Addr, score int, acted bool) {
	if c == nil {
		return
	}
	o := c.opt.Load()
	if !o.Enabled || (!acted && (o.MinScore <= 0 || score < o.MinScore)) || !c.svc.lookable(addr) {
		return
	}
	addr = addr.Unmap()
	now := c.now()
	if now.UnixNano() < c.paused.Load() {
		return // the service's allowance is used up: nothing to wait for
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.cache[addr]; ok && now.Sub(e.At) <= o.Cache || addr == c.busy {
		return
	}
	if w, ok := c.pending[addr]; ok {
		w.score, w.hits = max(w.score, score), w.hits+1
		c.pending[addr] = w
		return
	}
	w := want{score: score, hits: 1, since: now}
	if len(c.pending) >= maxQueue {
		if _, ok := c.pending[c.worst]; !ok {
			c.findWorst()
		}
		if !w.before(c.pending[c.worst]) {
			c.Dropped.Add(1)
			return
		}
		delete(c.pending, c.worst)
		c.Dropped.Add(1)
		c.pending[addr] = w
		c.findWorst()
	} else {
		c.pending[addr] = w
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// findWorst finds the least suspicious client waiting; c.mu is held.
func (c *Client[A]) findWorst() {
	found := false
	for a, x := range c.pending {
		if !found || c.pending[c.worst].before(x) {
			c.worst, found = a, true
		}
	}
}

// pop takes the most suspicious client waiting, dropping those that waited
// too long.
func (c *Client[A]) pop(now time.Time) (netip.Addr, want, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var best netip.Addr
	var bw want
	found := false
	for a, w := range c.pending {
		if now.Sub(w.since) > maxWait {
			delete(c.pending, a)
			continue
		}
		if !found || w.before(bw) {
			best, bw, found = a, w, true
		}
	}
	if found {
		delete(c.pending, best)
		c.busy = best
	}
	return best, bw, found
}

// putBack queues a client again that the pace held back.
func (c *Client[A]) putBack(addr netip.Addr, w want) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.pending[addr]; ok {
		w.score, w.hits = max(w.score, old.score), w.hits+old.hits
	}
	c.pending[addr] = w
}

// Run looks the queued addresses up until ctx ends.
func (c *Client[A]) Run(ctx context.Context) {
	if c == nil {
		return
	}
	t := time.NewTicker(gap)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.wake:
		case <-t.C:
		}
		if now := c.now(); now.Sub(last) >= gap && c.ready(ctx, now) {
			if addr, w, ok := c.pop(now); ok {
				last = now
				c.handle(ctx, addr, w)
			}
		}
	}
}

// ready reports whether a lookup may go out now: on, and neither the daily
// limit nor the service's allowance used up.
func (c *Client[A]) ready(ctx context.Context, now time.Time) bool {
	if !c.opt.Load().Enabled {
		return false
	}
	if c.full.Load() && c.day.Load().(string) == now.UTC().Format("2006-01-02") {
		return false
	}
	return !c.pausedAt(ctx, now)
}

func (c *Client[A]) handle(ctx context.Context, addr netip.Addr, w want) {
	defer func() {
		c.mu.Lock()
		c.busy = netip.Addr{}
		c.mu.Unlock()
	}()
	o := c.opt.Load()
	if !o.Enabled {
		return
	}
	if r := c.sharedAnswer(ctx, addr.Unmap(), o.Cache); r != nil {
		return // another worker asked: no lookup spent
	}
	if !c.takePace(ctx, c.now()) {
		c.putBack(addr, w)
		return
	}
	if _, err := c.Lookup(ctx, addr); err != nil && !errors.Is(err, ErrFull) {
		c.log.Warn(c.svc.ID+" lookup failed", "err", err)
	}
}

// ErrFull: today's lookups, or the service's allowance, are used up. A
// Client returns it naming its service; errors.Is finds it either way.
var ErrFull = errors.New("the lookups are used up for now: the daily limit, or the service's allowance for the key")

// fullError is ErrFull with the service's name in it.
type fullError struct{ title string }

func (e fullError) Error() string {
	return "the lookups are used up for now: the daily limit, or " + e.title + "'s allowance for the key"
}

func (e fullError) Is(target error) bool { return target == ErrFull }

func (c *Client[A]) errFull() error { return fullError{c.svc.Title} }

// Lookup asks for addr now, or takes the answer another worker had: what
// the queue does, and the dashboard's "check an address". It counts against
// the daily limit when it asks the service, and is refused while the
// service's allowance is used up; the pace is the queue's alone.
func (c *Client[A]) Lookup(ctx context.Context, addr netip.Addr) (*A, error) {
	if c == nil {
		return nil, errors.New("lookups are not set up")
	}
	o := c.opt.Load()
	addr = addr.Unmap()
	if !Lookable(addr) {
		return nil, fmt.Errorf("%s is not a public address: %s is not asked about it", addr, c.svc.Title)
	}
	if !c.svc.lookable(addr) {
		return nil, fmt.Errorf("%s knows no IPv6 address: it is not asked about %s", c.svc.Title, addr)
	}
	if r := c.sharedAnswer(ctx, addr, o.Cache); r != nil {
		return r, nil
	}
	if c.pausedAt(ctx, c.now()) {
		return nil, c.errFull()
	}
	if err := c.count(ctx); err != nil {
		return nil, err
	}
	r, err := c.ask(ctx, addr, o)
	if err != nil {
		c.lastErr.Store(&Failure{At: c.now().UTC(), Err: err.Error()})
		return nil, err
	}
	c.Looked.Add(1)
	c.lastAt.Store(c.now().UnixNano())
	c.keep(addr, entry[A]{R: *r, At: c.now()})
	if c.shared != nil {
		if data, err := json.Marshal(entry[A]{R: *r, At: c.now()}); err == nil {
			_ = c.shared.PutFor(ctx, c.svc.ID+":"+addr.String(), string(data), o.Cache)
		}
	}
	return r, nil
}

// sharedAnswer is an answer another worker had and kept, nil if none.
func (c *Client[A]) sharedAnswer(ctx context.Context, addr netip.Addr, ttl time.Duration) *A {
	if c.shared == nil {
		return nil
	}
	v, err := c.shared.Get(ctx, c.svc.ID+":"+addr.String())
	if err != nil || v == "" {
		return nil
	}
	var e entry[A]
	if json.Unmarshal([]byte(v), &e) != nil || c.now().Sub(e.At) > ttl || (c.svc.Usable != nil && !c.svc.Usable(&e.R)) {
		return nil
	}
	if c.svc.Decoded != nil {
		c.svc.Decoded(&e.R)
	}
	c.keep(addr, e)
	r := e.R
	return &r
}

// count takes one of today's lookups, and refuses past the limit. The
// limit is the one in effect now, not the one a lookup started with: a
// limit raised meanwhile is not marked full by the old one.
func (c *Client[A]) count(ctx context.Context) error {
	limit := c.opt.Load().DailyLimit
	today := c.now().UTC().Format("2006-01-02")
	if c.day.Load().(string) != today {
		c.day.Store(today)
		c.lookups.Store(0)
		c.full.Store(false)
	}
	if limit <= 0 || c.full.Load() {
		c.full.Store(true)
		return c.errFull()
	}
	var n int64
	if c.shared != nil {
		// Read before counting: a worker that finds the limit reached takes
		// nothing, so restarts and refused lookups do not push the count
		// past it. Two workers at the last lookup may still both count.
		if n, ok := c.sharedCount(ctx, today); ok && n >= int64(limit) {
			c.lookups.Store(n)
			c.full.Store(true)
			return c.errFull()
		}
		var err error
		if n, err = c.shared.Incr(ctx, c.dayKey(today), 26*time.Hour); err != nil {
			return fmt.Errorf("the daily count is not shared: %w", err)
		}
		c.lookups.Store(n)
	} else if n = c.lookups.Add(1); n > int64(limit) {
		c.lookups.Add(-1) // refused: not one of today's lookups
	}
	if n > int64(limit) {
		c.full.Store(true)
		return c.errFull()
	}
	return nil
}

// dayKey names the cluster's count of the lookups of day.
func (c *Client[A]) dayKey(day string) string { return c.svc.ID + ":day:" + day }

// sharedCount is the cluster's count of today's lookups, false if it could
// not be read.
func (c *Client[A]) sharedCount(ctx context.Context, today string) (int64, bool) {
	v, err := c.shared.Get(ctx, c.dayKey(today))
	if err != nil {
		return 0, false
	}
	if v == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil
}

// currentAllowance is the latest the service told any worker, nil if none
// or it ran out.
func (c *Client[A]) currentAllowance(ctx context.Context, now time.Time) *Allowance {
	a := c.allowance.Load()
	if c.shared != nil {
		if v, err := c.shared.Get(ctx, c.keyed("allowance")); err == nil && v != "" {
			var s Allowance
			if json.Unmarshal([]byte(v), &s) == nil && (a == nil || s.Seen.After(a.Seen)) {
				a = &s
				c.allowance.Store(a)
			}
		}
	}
	if a == nil || !now.Before(a.Reset) {
		return nil
	}
	return a
}

// pausedAt reports whether the service's allowance is used up at now:
// after a 429, or an answer that said none are left.
func (c *Client[A]) pausedAt(ctx context.Context, now time.Time) bool {
	until := c.paused.Load()
	if c.shared != nil {
		if v, err := c.shared.Get(ctx, c.keyed("paused")); err == nil && v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > until {
				until = n
				c.paused.Store(n)
			}
		}
	}
	return now.UnixNano() < until
}

// pause stops the lookups until t, on every worker.
func (c *Client[A]) pause(ctx context.Context, t time.Time) {
	now := c.now()
	if !t.After(now) {
		return
	}
	c.paused.Store(t.UnixNano())
	if c.shared != nil {
		_ = c.shared.PutFor(ctx, c.keyed("paused"), strconv.FormatInt(t.UnixNano(), 10), t.Sub(now)+time.Minute)
	}
}

// takePace claims the next lookup of the pace that spreads what the
// service has left over the time until it renews. Without word from the
// service there is no pace, only the daily limit. With cluster.redis one
// worker claims each turn: the first to count it.
func (c *Client[A]) takePace(ctx context.Context, now time.Time) bool {
	a := c.currentAllowance(ctx, now)
	if a == nil || a.Remaining <= 0 {
		return a == nil // none left: pausedAt holds them until the reset
	}
	spacing := a.Reset.Sub(now) / time.Duration(a.Remaining)
	spacing = min(max(spacing, gap), maxSpacing)
	if c.shared == nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if now.Before(c.nextAt) {
			return false
		}
		c.nextAt = now.Add(spacing)
		return true
	}
	next := int64(0)
	if v, err := c.shared.Get(ctx, c.keyed("next")); err == nil && v != "" {
		next, _ = strconv.ParseInt(v, 10, 64)
	}
	if now.UnixNano() < next {
		return false
	}
	if n, err := c.shared.Incr(ctx, c.keyed("turn")+":"+strconv.FormatInt(next, 10), spacing+time.Minute); err != nil || n != 1 {
		return false // another worker took this turn
	}
	_ = c.shared.PutFor(ctx, c.keyed("next"), strconv.FormatInt(now.Add(spacing).UnixNano(), 10), spacing+time.Minute)
	return true
}

// learn keeps what the service's headers say of the key's allowance, and
// pauses when none is left.
func (c *Client[A]) learn(ctx context.Context, h http.Header) {
	now := c.now()
	limit, errL := strconv.Atoi(h.Get("X-Ratelimit-Limit"))
	remaining, errR := strconv.Atoi(h.Get("X-Ratelimit-Remaining"))
	reset, ok := resetTime(h.Get("X-Ratelimit-Reset"), now)
	if errL != nil || errR != nil || !ok || limit < 0 || remaining < 0 {
		return
	}
	a := &Allowance{Limit: limit, Remaining: min(remaining, limit), Reset: reset.UTC(), Seen: now.UTC()}
	c.allowance.Store(a)
	if c.shared != nil {
		if data, err := json.Marshal(a); err == nil {
			_ = c.shared.PutFor(ctx, c.keyed("allowance"), string(data), reset.Sub(now)+time.Minute)
		}
	}
	if a.Remaining == 0 {
		c.pause(ctx, reset)
	}
}

// resetTime reads a reset header: Unix seconds, or seconds from now. A
// time in the past or more than a month away is not believed.
func resetTime(v string, now time.Time) (time.Time, bool) {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	t := time.Unix(n, 0)
	if n < 1_000_000_000 {
		t = now.Add(time.Duration(n) * time.Second)
	}
	if !t.After(now) || t.Sub(now) > maxReset {
		return time.Time{}, false
	}
	return t, true
}

// until429 is when lookups may go again after a 429: the service's reset,
// its Retry-After, or else the next UTC midnight.
func (c *Client[A]) until429(h http.Header) time.Time {
	now := c.now()
	if t, ok := resetTime(h.Get("X-Ratelimit-Reset"), now); ok {
		return t
	}
	if v := h.Get("Retry-After"); v != "" {
		if t, ok := resetTime(v, now); ok {
			return t
		}
		if t, err := http.ParseTime(v); err == nil && t.After(now) && t.Sub(now) <= maxReset {
			return t
		}
	}
	d := now.UTC()
	return time.Date(d.Year(), d.Month(), d.Day()+1, 0, 0, 0, 0, time.UTC)
}

// ask asks the service about addr.
func (c *Client[A]) ask(ctx context.Context, addr netip.Addr, o *Options) (*A, error) {
	req, err := c.svc.Request(ctx, addr, o)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) && ue.Unwrap() != nil {
			err = ue.Unwrap() // without the URL
		}
		return nil, fmt.Errorf("%s: %w", c.svc.ID, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode == http.StatusOK || c.svc.notFound(resp.StatusCode) { // not found: never seen; it counts at the service too
		c.learn(ctx, resp.Header)
		return c.svc.Read(resp.StatusCode, body, o)
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		until := c.until429(resp.Header)
		c.pause(ctx, until)
		when := until.UTC().Format("Mon 2 Jan 15:04 UTC")
		if o.Key != "" {
			return nil, fmt.Errorf("%s: %s's allowance for this key is used up (HTTP 429); lookups start again %s", c.svc.ID, c.svc.Title, when)
		}
		return nil, fmt.Errorf("%s: %s's allowance without a key is used up (HTTP 429); lookups start again %s, and a free key allows more", c.svc.ID, c.svc.Title, when)
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, fmt.Errorf("%s: the key was refused (HTTP %d)", c.svc.ID, resp.StatusCode)
	}
	return nil, fmt.Errorf("%s: HTTP %d", c.svc.ID, resp.StatusCode)
}

// Clip keeps the first n bytes of what a third party wrote, without control
// characters.
func Clip(s string, n int) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			out = append(out, r)
		}
	}
	s = string(out)
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// keep remembers an answer, dropping the oldest past maxCached.
func (c *Client[A]) keep(addr netip.Addr, e entry[A]) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.cache[addr]; !ok {
		c.order = append(c.order, addr)
	}
	c.cache[addr] = e
	for len(c.order) > maxCached {
		delete(c.cache, c.order[0])
		c.order = c.order[1:]
	}
}

// Status is how the lookups stand, for the dashboard.
type Status struct {
	Lookups     int64      `json:"lookups_today"` // today's, the cluster's with Redis; never past the limit
	Full        bool       `json:"full"`          // the lookups are used up for now
	Paused      time.Time  `json:"paused_until,omitzero"`
	Allowance   *Allowance `json:"allowance,omitempty"` // the service's word on the key
	Cached      int        `json:"cached"`
	Waiting     int        `json:"waiting"`
	Looked      uint64     `json:"looked"` // by this worker since it started
	Dropped     uint64     `json:"dropped,omitempty"`
	Skipped     uint64     `json:"skipped,omitempty"`
	LastLookup  time.Time  `json:"last_lookup,omitzero"`
	LastFailure *Failure   `json:"last_failure,omitempty"`
}

// Status is how the lookups stand.
func (c *Client[A]) Status() Status {
	if c == nil {
		return Status{}
	}
	now := c.now()
	c.mu.Lock()
	st := Status{Cached: len(c.cache), Waiting: len(c.pending)}
	c.mu.Unlock()
	today := now.UTC().Format("2006-01-02")
	if c.day.Load().(string) == today {
		st.Lookups, st.Full = c.lookups.Load(), c.full.Load()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	// With Redis, the count is the cluster's, also on a worker that has not
	// looked anything up since it started.
	limit := int64(c.opt.Load().DailyLimit)
	if c.shared != nil {
		if n, ok := c.sharedCount(ctx, today); ok {
			st.Lookups, st.Full = n, st.Full || n >= limit
		}
	}
	// What two workers counted at once for the last lookup, or a count of
	// an older version, which counted the refused ones too: past the limit
	// is the limit.
	st.Lookups = min(st.Lookups, max(limit, 0))
	if c.pausedAt(ctx, now) {
		st.Full, st.Paused = true, time.Unix(0, c.paused.Load()).UTC()
	}
	st.Allowance = c.currentAllowance(ctx, now)
	st.Looked, st.Dropped, st.Skipped, st.LastFailure = c.Looked.Load(), c.Dropped.Load(), c.Skipped.Load(), c.lastErr.Load()
	if n := c.lastAt.Load(); n != 0 {
		st.LastLookup = time.Unix(0, n)
	}
	return st
}

// keyed names what workers share of the key's allowance under the key's
// own tag: another key has another allowance.
func (c *Client[A]) keyed(name string) string {
	tag := "none"
	if k := c.opt.Load().Key; k != "" {
		sum := sha256.Sum256([]byte(k))
		tag = hex.EncodeToString(sum[:6])
	}
	return c.svc.ID + ":" + name + ":" + tag
}
