// Package greynoise asks GreyNoise (greynoise.io) what it knows of the
// addresses tempeh finds suspicious: whether they scan the internet at
// large (noise), belong to a common business service (RIOT), and whether
// GreyNoise calls them benign or malicious. Rules see the answer as
// client.greynoise.
//
// A request never waits for GreyNoise. A client whose answer could still
// matter is put in a queue, the most suspicious first; a worker looks it up
// in the background, at most once a second and within a daily limit, and
// keeps the answer. GreyNoise says in each answer how many lookups the key
// has left and until when: tempeh spreads them over that time and stops
// when they are used up, rather than spend a week's allowance in an hour.
// With cluster.redis the answers, the counts and the pace are shared, so
// the workers ask once between them. Only public addresses are sent: never
// a private one, a Tor circuit or a pseudonym.
package greynoise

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
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/onion"
)

// Options configure the lookups. The key is set on the dashboard (kept as a
// secret) or with TEMPEH_GREYNOISE_KEY, never in tempeh.yaml.
type Options struct {
	Enabled bool `yaml:"enabled"`
	// DailyLimit is how many addresses are looked up a day (UTC), by all
	// workers together with cluster.redis. GreyNoise's own allowance, which
	// its answers tell, is kept to as well.
	DailyLimit int `yaml:"daily_limit"`
	// Cache is how long an answer is kept.
	Cache time.Duration `yaml:"cache"`
	// MinScore: a client scored this much is looked up even when it was
	// let through; one blocked, challenged or tarpitted always is.
	MinScore int    `yaml:"min_score"`
	Key      string `yaml:"-"`
	// Endpoint replaces GreyNoise's API, for tests; never from a file.
	Endpoint string `yaml:"-"`
}

// Defaults are the options without a greynoise section.
func Defaults() Options {
	return Options{DailyLimit: 100, Cache: 24 * time.Hour, MinScore: 30}
}

// Shared is where workers keep what they share (cluster.redis); nil alone.
type Shared interface {
	Get(ctx context.Context, name string) (string, error)
	PutFor(ctx context.Context, name, value string, ttl time.Duration) error
	Incr(ctx context.Context, name string, ttl time.Duration) (int64, error)
}

// API is GreyNoise's community endpoint; the address goes after it.
const API = "https://api.greynoise.io/v3/community/"

const (
	maxCached  = 50_000
	maxQueue   = 1024
	maxBody    = 64 << 10
	gap        = time.Second    // between two lookups
	maxWait    = time.Hour      // a client waiting longer is dropped: it went quiet
	maxSpacing = 24 * time.Hour // the pace never waits longer than this between two
	maxReset   = 32 * 24 * time.Hour
)

// entry is an answer and when it was had.
type entry struct {
	R  engine.GreyNoise `json:"r"`
	At time.Time        `json:"at"`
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

// Allowance is what GreyNoise said the key has left: its X-RateLimit
// headers, as of the last answer.
type Allowance struct {
	Limit     int       `json:"limit"`
	Remaining int       `json:"remaining"`
	Reset     time.Time `json:"reset"`
	Seen      time.Time `json:"seen"`
}

// Client looks addresses up and keeps the answers. A nil Client looks
// nothing up and knows nothing.
type Client struct {
	opt    atomic.Pointer[Options]
	shared Shared
	http   *http.Client
	log    *slog.Logger
	now    func() time.Time

	wake    chan struct{}
	mu      sync.Mutex
	cache   map[netip.Addr]entry
	order   []netip.Addr // oldest first, to drop when full
	pending map[netip.Addr]want
	worst   netip.Addr // of pending, when it is full: checked in O(1) on a request's path
	busy    netip.Addr // being looked up now
	nextAt  time.Time  // the pace, without cluster.redis

	day       atomic.Value // string: the UTC day the counts are of
	lookups   atomic.Int64 // this day's, as last counted
	full      atomic.Bool  // the daily limit is reached today
	paused    atomic.Int64 // unix nanoseconds until which GreyNoise's allowance is used up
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

// New makes a client; shared may be nil.
func New(opt Options, shared Shared, log *slog.Logger) *Client {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := &Client{shared: shared, log: log, now: time.Now,
		http: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		wake: make(chan struct{}, 1), cache: map[netip.Addr]entry{}, pending: map[netip.Addr]want{}}
	c.day.Store("")
	c.Configure(opt)
	return c
}

// Configure takes up new options; the queue and the answers stay.
func (c *Client) Configure(opt Options) {
	if c == nil {
		return
	}
	d := Defaults()
	if opt.DailyLimit < 0 {
		opt.DailyLimit = 0
	}
	if opt.Cache <= 0 {
		opt.Cache = d.Cache
	}
	if old := c.opt.Load(); old != nil && old.Key != opt.Key {
		// Another key has another allowance.
		c.allowance.Store(nil)
		c.paused.Store(0)
	}
	c.opt.Store(&opt)
}

// Options are the options in use.
func (c *Client) Options() Options {
	if c == nil {
		return Options{}
	}
	return *c.opt.Load()
}

// Lookable reports whether addr is one GreyNoise may be asked about: a
// public unicast address, not a Tor circuit.
func Lookable(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsValid() && addr.IsGlobalUnicast() && !addr.IsPrivate() && !onion.Circuit(addr) &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(addr) // carrier-grade NAT
}

// Known is what is known of addr, nil if it was not looked up (or the
// answer is older than the cache keeps them). It takes no network trip.
func (c *Client) Known(addr netip.Addr) *engine.GreyNoise {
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

// Skip counts a suspicious client left out because its answer would change
// nothing: it was blocked outright, banned, is on a GreyNoise list already,
// or is a bot whose identity was confirmed.
func (c *Client) Skip() {
	if c != nil && c.opt.Load().Enabled {
		c.Skipped.Add(1)
	}
}

// Consider queues addr for a lookup when the decision on its request makes
// it worth one: blocked, challenged, tarpitted, or scored min_score. It
// never waits. A full queue keeps the most suspicious clients.
func (c *Client) Consider(addr netip.Addr, score int, acted bool) {
	if c == nil {
		return
	}
	o := c.opt.Load()
	if !o.Enabled || (!acted && (o.MinScore <= 0 || score < o.MinScore)) || !Lookable(addr) {
		return
	}
	addr = addr.Unmap()
	now := c.now()
	if now.UnixNano() < c.paused.Load() {
		return // GreyNoise's allowance is used up: nothing to wait for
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
func (c *Client) findWorst() {
	found := false
	for a, x := range c.pending {
		if !found || c.pending[c.worst].before(x) {
			c.worst, found = a, true
		}
	}
}

// pop takes the most suspicious client waiting, dropping those that waited
// too long.
func (c *Client) pop(now time.Time) (netip.Addr, want, bool) {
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
func (c *Client) putBack(addr netip.Addr, w want) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.pending[addr]; ok {
		w.score, w.hits = max(w.score, old.score), w.hits+old.hits
	}
	c.pending[addr] = w
}

// Run looks the queued addresses up until ctx ends.
func (c *Client) Run(ctx context.Context) {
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
// limit nor GreyNoise's allowance used up.
func (c *Client) ready(ctx context.Context, now time.Time) bool {
	if !c.opt.Load().Enabled {
		return false
	}
	if c.full.Load() && c.day.Load().(string) == now.UTC().Format("2006-01-02") {
		return false
	}
	return !c.pausedAt(ctx, now)
}

func (c *Client) handle(ctx context.Context, addr netip.Addr, w want) {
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
		c.log.Warn("greynoise lookup failed", "err", err)
	}
}

// ErrFull: today's lookups, or GreyNoise's allowance, are used up.
var ErrFull = errors.New("the lookups are used up for now: the daily limit, or GreyNoise's allowance for the key")

// Lookup asks for addr now, or takes the answer another worker had: what
// the queue does, and the dashboard's "check an address". It counts against
// the daily limit when it asks GreyNoise, and is refused while GreyNoise's
// allowance is used up; the pace is the queue's alone.
func (c *Client) Lookup(ctx context.Context, addr netip.Addr) (*engine.GreyNoise, error) {
	if c == nil {
		return nil, errors.New("greynoise is not set up")
	}
	o := c.opt.Load()
	addr = addr.Unmap()
	if !Lookable(addr) {
		return nil, fmt.Errorf("%s is not a public address: GreyNoise is not asked about it", addr)
	}
	if r := c.sharedAnswer(ctx, addr, o.Cache); r != nil {
		return r, nil
	}
	if c.pausedAt(ctx, c.now()) {
		return nil, ErrFull
	}
	if err := c.count(ctx, o.DailyLimit); err != nil {
		return nil, err
	}
	r, err := c.ask(ctx, addr, o)
	if err != nil {
		c.lastErr.Store(&Failure{At: c.now().UTC(), Err: err.Error()})
		return nil, err
	}
	c.Looked.Add(1)
	c.lastAt.Store(c.now().UnixNano())
	c.keep(addr, entry{R: *r, At: c.now()})
	if c.shared != nil {
		if data, err := json.Marshal(entry{R: *r, At: c.now()}); err == nil {
			_ = c.shared.PutFor(ctx, "greynoise:"+addr.String(), string(data), o.Cache)
		}
	}
	return r, nil
}

// sharedAnswer is an answer another worker had and kept, nil if none.
func (c *Client) sharedAnswer(ctx context.Context, addr netip.Addr, ttl time.Duration) *engine.GreyNoise {
	if c.shared == nil {
		return nil
	}
	v, err := c.shared.Get(ctx, "greynoise:"+addr.String())
	if err != nil || v == "" {
		return nil
	}
	var e entry
	if json.Unmarshal([]byte(v), &e) != nil || c.now().Sub(e.At) > ttl {
		return nil
	}
	c.keep(addr, e)
	r := e.R
	return &r
}

// count takes one of today's lookups, and refuses past the limit.
func (c *Client) count(ctx context.Context, limit int) error {
	today := c.now().UTC().Format("2006-01-02")
	if c.day.Load().(string) != today {
		c.day.Store(today)
		c.lookups.Store(0)
		c.full.Store(false)
	}
	if limit <= 0 || c.full.Load() {
		c.full.Store(true)
		return ErrFull
	}
	var n int64
	if c.shared != nil {
		var err error
		if n, err = c.shared.Incr(ctx, "greynoise:day:"+today, 26*time.Hour); err != nil {
			return fmt.Errorf("the daily count is not shared: %w", err)
		}
		c.lookups.Store(n)
	} else {
		n = c.lookups.Add(1)
	}
	if n > int64(limit) {
		c.full.Store(true)
		return ErrFull
	}
	return nil
}

// currentAllowance is the latest GreyNoise told any worker, nil if none or
// it ran out.
func (c *Client) currentAllowance(ctx context.Context, now time.Time) *Allowance {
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

// pausedAt reports whether GreyNoise's allowance is used up at now: after a
// 429, or an answer that said none are left.
func (c *Client) pausedAt(ctx context.Context, now time.Time) bool {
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
func (c *Client) pause(ctx context.Context, t time.Time) {
	now := c.now()
	if !t.After(now) {
		return
	}
	c.paused.Store(t.UnixNano())
	if c.shared != nil {
		_ = c.shared.PutFor(ctx, c.keyed("paused"), strconv.FormatInt(t.UnixNano(), 10), t.Sub(now)+time.Minute)
	}
}

// takePace claims the next lookup of the pace that spreads what GreyNoise
// has left over the time until it renews. Without word from GreyNoise
// there is no pace, only the daily limit. With cluster.redis one worker
// claims each turn: the first to count it.
func (c *Client) takePace(ctx context.Context, now time.Time) bool {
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

// learn keeps what GreyNoise's headers say of the key's allowance, and
// pauses when none is left.
func (c *Client) learn(ctx context.Context, h http.Header) {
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

// until429 is when lookups may go again after a 429: GreyNoise's reset,
// its Retry-After, or else the next UTC midnight.
func (c *Client) until429(h http.Header) time.Time {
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

// community is GreyNoise's answer.
type community struct {
	Noise          bool   `json:"noise"`
	RIOT           bool   `json:"riot"`
	Classification string `json:"classification"`
	Name           string `json:"name"`
}

func (c *Client) ask(ctx context.Context, addr netip.Addr, o *Options) (*engine.GreyNoise, error) {
	api := API
	if o.Endpoint != "" {
		api = o.Endpoint
	}
	req, err := http.NewRequestWithContext(ctx, "GET", api+addr.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "tempeh")
	if o.Key != "" {
		req.Header.Set("key", o.Key)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) && ue.Unwrap() != nil {
			err = ue.Unwrap() // without the URL
		}
		return nil, fmt.Errorf("greynoise: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNotFound: // 404: never seen; it counts at GreyNoise too
		c.learn(ctx, resp.Header)
		var a community
		if err := json.Unmarshal(body, &a); err != nil && resp.StatusCode == http.StatusOK {
			return nil, errors.New("greynoise: an answer that is not JSON")
		}
		return &engine.GreyNoise{Seen: resp.StatusCode == http.StatusOK && (a.Noise || a.RIOT),
			Classification: oneOf(a.Classification, "benign", "malicious", "unknown"),
			Noise:          a.Noise, RIOT: a.RIOT, Name: clip(a.Name, 100)}, nil
	case http.StatusTooManyRequests:
		until := c.until429(resp.Header)
		c.pause(ctx, until)
		when := until.UTC().Format("Mon 2 Jan 15:04 UTC")
		if o.Key != "" {
			return nil, fmt.Errorf("greynoise: GreyNoise's allowance for this key is used up (HTTP 429); lookups start again %s", when)
		}
		return nil, fmt.Errorf("greynoise: GreyNoise's allowance without a key is used up (HTTP 429); lookups start again %s, and a free key allows more", when)
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, fmt.Errorf("greynoise: the key was refused (HTTP %d)", resp.StatusCode)
	}
	return nil, fmt.Errorf("greynoise: HTTP %d", resp.StatusCode)
}

func oneOf(s string, allowed ...string) string {
	for _, a := range allowed {
		if s == a {
			return s
		}
	}
	return ""
}

// clip keeps the first n bytes of what a third party wrote, without control
// characters.
func clip(s string, n int) string {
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
func (c *Client) keep(addr netip.Addr, e entry) {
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
	Lookups     int64      `json:"lookups_today"` // this worker's count of today, or the cluster's
	Full        bool       `json:"full"`          // the lookups are used up for now
	Paused      time.Time  `json:"paused_until,omitzero"`
	Allowance   *Allowance `json:"allowance,omitempty"` // GreyNoise's word on the key
	Cached      int        `json:"cached"`
	Waiting     int        `json:"waiting"`
	Looked      uint64     `json:"looked"` // by this worker since it started
	Dropped     uint64     `json:"dropped,omitempty"`
	Skipped     uint64     `json:"skipped,omitempty"`
	LastLookup  time.Time  `json:"last_lookup,omitzero"`
	LastFailure *Failure   `json:"last_failure,omitempty"`
}

// Status is how the lookups stand.
func (c *Client) Status() Status {
	if c == nil {
		return Status{}
	}
	now := c.now()
	c.mu.Lock()
	st := Status{Cached: len(c.cache), Waiting: len(c.pending)}
	c.mu.Unlock()
	if c.day.Load().(string) == now.UTC().Format("2006-01-02") {
		st.Lookups, st.Full = c.lookups.Load(), c.full.Load()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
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
func (c *Client) keyed(name string) string {
	tag := "none"
	if k := c.opt.Load().Key; k != "" {
		sum := sha256.Sum256([]byte(k))
		tag = hex.EncodeToString(sum[:6])
	}
	return "greynoise:" + name + ":" + tag
}
