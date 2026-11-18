// Package greynoise asks GreyNoise (greynoise.io) what it knows of the
// addresses tempeh finds suspicious: whether they scan the internet at
// large (noise), belong to a common business service (RIOT), and whether
// GreyNoise calls them benign or malicious. Rules see the answer as
// client.greynoise.
//
// A request never waits for GreyNoise. A client that was blocked,
// challenged, tarpitted or scored past min_score is put in a queue; a
// worker looks it up in the background, at most once a second and within a
// daily limit, and keeps the answer for a day. The client's next request
// carries it. With cluster.redis the answers and the daily count are shared,
// so the workers ask once between them. Only public addresses are sent:
// never a private one, a Tor circuit or a pseudonym.
package greynoise

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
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
	// workers together with cluster.redis. GreyNoise's free community API
	// allows few without a key and more with a free one.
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
	maxCached = 50_000
	maxQueue  = 1024
	maxBody   = 64 << 10
	gap       = time.Second // between two lookups
)

// entry is an answer and when it was had.
type entry struct {
	R  engine.GreyNoise `json:"r"`
	At time.Time        `json:"at"`
}

// Client looks addresses up and keeps the answers. A nil Client looks
// nothing up and knows nothing.
type Client struct {
	opt    atomic.Pointer[Options]
	shared Shared
	http   *http.Client
	log    *slog.Logger
	now    func() time.Time

	queue   chan netip.Addr
	mu      sync.Mutex
	cache   map[netip.Addr]entry
	order   []netip.Addr // oldest first, to drop when full
	waiting map[netip.Addr]bool

	day     atomic.Value // string: the UTC day the counts are of
	lookups atomic.Int64 // this day's, as last counted
	full    atomic.Bool  // the daily limit, or GreyNoise's, is reached today
	Looked  atomic.Uint64
	Dropped atomic.Uint64 // the queue was full
	lastErr atomic.Pointer[Failure]
	lastAt  atomic.Int64 // unix nanoseconds of the last lookup that worked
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
		http:  &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		queue: make(chan netip.Addr, maxQueue), cache: map[netip.Addr]entry{}, waiting: map[netip.Addr]bool{}}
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

// Consider queues addr for a lookup when the decision on its request makes
// it worth one: blocked, challenged, tarpitted, or scored min_score. It
// never waits; a full queue drops it.
func (c *Client) Consider(addr netip.Addr, score int, acted bool) {
	if c == nil {
		return
	}
	o := c.opt.Load()
	if !o.Enabled || (!acted && (o.MinScore <= 0 || score < o.MinScore)) || !Lookable(addr) || c.full.Load() {
		return
	}
	addr = addr.Unmap()
	c.mu.Lock()
	e, cached := c.cache[addr]
	fresh := cached && c.now().Sub(e.At) <= o.Cache
	if fresh || c.waiting[addr] {
		c.mu.Unlock()
		return
	}
	c.waiting[addr] = true
	c.mu.Unlock()
	select {
	case c.queue <- addr:
	default:
		c.mu.Lock()
		delete(c.waiting, addr)
		c.mu.Unlock()
		c.Dropped.Add(1)
	}
}

// Run looks the queued addresses up until ctx ends.
func (c *Client) Run(ctx context.Context) {
	if c == nil {
		return
	}
	t := time.NewTicker(gap)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case addr := <-c.queue:
			c.handle(ctx, addr)
			select { // at most one a second
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}
}

func (c *Client) handle(ctx context.Context, addr netip.Addr) {
	defer func() {
		c.mu.Lock()
		delete(c.waiting, addr)
		c.mu.Unlock()
	}()
	if !c.opt.Load().Enabled {
		return
	}
	if _, err := c.Lookup(ctx, addr); err != nil && !errors.Is(err, ErrFull) {
		c.log.Warn("greynoise lookup failed", "err", err)
	}
}

// ErrFull: today's lookups are used up.
var ErrFull = errors.New("the daily limit of lookups is reached; they start again at midnight UTC")

// Lookup asks for addr now, or takes the answer another worker had: what
// the queue does, and the dashboard's "check an address". It counts against
// the daily limit when it asks GreyNoise.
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
	case http.StatusOK, http.StatusNotFound: // 404: never seen
		var a community
		if err := json.Unmarshal(body, &a); err != nil && resp.StatusCode == http.StatusOK {
			return nil, errors.New("greynoise: an answer that is not JSON")
		}
		return &engine.GreyNoise{Seen: resp.StatusCode == http.StatusOK && (a.Noise || a.RIOT),
			Classification: oneOf(a.Classification, "benign", "malicious", "unknown"),
			Noise:          a.Noise, RIOT: a.RIOT, Name: clip(a.Name, 100)}, nil
	case http.StatusTooManyRequests:
		c.full.Store(true) // GreyNoise's own limit: until tomorrow
		if o.Key != "" {   // the key's own allowance, lower than daily_limit
			return nil, errors.New("greynoise: GreyNoise's limit for this key is reached (HTTP 429); lookups start again tomorrow, and a daily_limit at the key's allowance keeps tempeh under it")
		}
		return nil, errors.New("greynoise: GreyNoise's limit without a key is reached (HTTP 429); a free key allows more")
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
	Lookups     int64     `json:"lookups_today"` // this worker's count of today, or the cluster's
	Full        bool      `json:"full"`          // today's lookups are used up
	Cached      int       `json:"cached"`
	Waiting     int       `json:"waiting"`
	Looked      uint64    `json:"looked"` // by this worker since it started
	Dropped     uint64    `json:"dropped,omitempty"`
	LastLookup  time.Time `json:"last_lookup,omitzero"`
	LastFailure *Failure  `json:"last_failure,omitempty"`
}

// Status is how the lookups stand.
func (c *Client) Status() Status {
	if c == nil {
		return Status{}
	}
	c.mu.Lock()
	st := Status{Cached: len(c.cache), Waiting: len(c.waiting)}
	c.mu.Unlock()
	if c.day.Load().(string) == c.now().UTC().Format("2006-01-02") {
		st.Lookups, st.Full = c.lookups.Load(), c.full.Load()
	}
	st.Looked, st.Dropped, st.LastFailure = c.Looked.Load(), c.Dropped.Load(), c.lastErr.Load()
	if n := c.lastAt.Load(); n != 0 {
		st.LastLookup = time.Unix(0, n)
	}
	return st
}
