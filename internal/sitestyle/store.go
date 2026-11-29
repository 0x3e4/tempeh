package sitestyle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/page"
	"github.com/0x3e4/tempeh/internal/state"
)

// How often and how long.
const (
	refreshEvery = 24 * time.Hour
	readTimeout  = 30 * time.Second
	minManual    = 30 * time.Second // between reads asked for by hand
	maxLearned   = 100              // hosts learned under a *.domain
	learnEvery   = 10 * time.Second // at most one new such host per
	forgetAfter  = 7 * 24 * time.Hour
)

// retryAfter is how long after the nth failed read in a row tempeh tries
// again.
func retryAfter(n int) time.Duration {
	switch {
	case n <= 1:
		return 5 * time.Minute
	case n == 2:
		return 15 * time.Minute
	case n == 3:
		return time.Hour
	}
	return 6 * time.Hour
}

// Store keeps the look of each host whose pages take part of it from the
// site, reads them in the background, and keeps the last good read across
// restarts (in file).
type Store struct {
	get  Getter
	file string
	log  *slog.Logger
	now  func() time.Time

	mu      sync.RWMutex
	hosts   map[string]*entry
	theme   *page.Theme
	derived map[derivedKey]derivedTheme
	learned time.Time // when a host was last learned, or tried to be
	wake    chan struct{}
	gen     uint64 // of the last snapshot

	saveMu  sync.Mutex // one write of the file at a time
	written uint64     // the snapshot last written
}

type entry struct {
	Site    *page.Site        `json:"site,omitempty"`
	Sources map[string]string `json:"sources,omitempty"`
	Fetched time.Time         `json:"fetched,omitzero"`
	Tried   time.Time         `json:"tried,omitzero"`
	Error   string            `json:"error,omitempty"`
	Learned bool              `json:"learned,omitempty"` // seen under a *.domain
	Seen    time.Time         `json:"seen,omitzero"`     // a learned host's last page
	Wants   []string          `json:"wants,omitempty"`   // what the last read read

	wants []string // what the pages for it take now
	next  time.Time
	fails int
	busy  bool
}

type derivedKey struct {
	theme *page.Theme
	host  string
}

type derivedTheme struct {
	site  *page.Site
	theme *page.Theme
}

// New makes a store reading through get, keeping its reads in file ("":
// in memory only).
func New(get Getter, file string, log *slog.Logger) *Store {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Store{get: get, file: file, log: log, now: time.Now, hosts: map[string]*entry{},
		derived: map[derivedKey]derivedTheme{}, wake: make(chan struct{}, 1)}
	s.load()
	return s
}

type saved struct {
	Version int               `json:"version"`
	Hosts   map[string]*entry `json:"hosts"`
}

func (s *Store) load() {
	if s.file == "" {
		return
	}
	data, err := os.ReadFile(s.file)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.log.Warn("site looks not read", "file", s.file, "err", err)
		}
		return
	}
	var v saved
	if err := json.Unmarshal(data, &v); err != nil || v.Version != 1 {
		s.log.Warn("site looks not read", "file", s.file, "err", err)
		return
	}
	for h, e := range v.Hosts {
		if e == nil || Normalize(h) != h || h == "" {
			continue
		}
		if e.Site != nil && !valid(e.Site) {
			e.Site = nil // a file changed by hand: nothing unchecked on a page
		}
		e.next = e.Fetched.Add(refreshEvery)
		s.hosts[h] = e
	}
}

// valid checks a site as Read leaves it.
func valid(st *page.Site) bool {
	for _, c := range []page.SiteColors{st.Light, st.Dark} {
		for _, v := range []string{c.Background, c.Text, c.Accent} {
			if v != "" && !isHex(v) {
				return false
			}
		}
	}
	if st.Name != cleanText(st.Name, 100) {
		return false
	}
	switch st.Font {
	case "", "sans", "serif", "mono":
	default:
		return false
	}
	if len(st.Logo) > 0 {
		typ, ok := page.LogoType(st.Logo, st.LogoType == "image/svg+xml")
		return ok && typ == st.LogoType
	}
	return st.LogoType == ""
}

func isHex(v string) bool {
	if len(v) != 7 || v[0] != '#' {
		return false
	}
	_, ok := hexColor(v[1:])
	return ok
}

// snapshot is the reads to save, copied under s.mu so that writing them
// (logos and all) doesn't hold up the pages, which read under it.
type snapshot struct {
	gen   uint64
	hosts map[string]entry
}

// snapshotLocked copies the reads to save; with s.mu held. nil without a
// file.
func (s *Store) snapshotLocked() *snapshot {
	if s.file == "" {
		return nil
	}
	s.gen++
	sn := &snapshot{gen: s.gen, hosts: map[string]entry{}}
	for h, e := range s.hosts {
		if e.Site != nil || e.Learned {
			sn.hosts[h] = *e // Site and Sources are replaced, never changed
		}
	}
	return sn
}

// write saves a snapshot, unless a newer one was saved already; without
// s.mu held.
func (s *Store) write(sn *snapshot) {
	if sn == nil {
		return
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if sn.gen <= s.written {
		return
	}
	v := saved{Version: 1, Hosts: make(map[string]*entry, len(sn.hosts))}
	for h, e := range sn.hosts {
		v.Hosts[h] = &e
	}
	data, err := json.Marshal(v)
	if err == nil {
		err = state.WriteFileAtomic(s.file, data, 0o640)
	}
	if err != nil {
		s.log.Warn("site looks not saved", "file", s.file, "err", err)
		return
	}
	s.written = sn.gen
}

// Configure takes up a (reloaded) theme and the hosts named (those of
// tempeh.yaml, added at runtime, the routes'): each host whose pages take
// part of the site's look is read, soon if it never was or now takes
// more.
func (s *Store) Configure(th *page.Theme, hosts []string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	sn := s.configure(th, hosts)
	s.mu.Unlock()
	s.write(sn)
	s.poke()
}

func (s *Store) configure(th *page.Theme, hosts []string) *snapshot {
	s.theme = th
	s.derived = map[derivedKey]derivedTheme{}
	want := map[string][]string{}
	for _, h := range append(slices.Clone(hosts), th.HostNames()...) {
		if h = Normalize(h); h == "" || strings.Contains(h, "*") {
			continue
		}
		if w := th.For(h).FromSite; len(w) > 0 {
			want[h] = w
		}
	}
	named := maps.Clone(want)
	now := s.now()
	for h, e := range s.hosts {
		if _, ok := want[h]; ok {
			continue
		}
		if w := th.For(h).FromSite; e.Learned && len(w) > 0 {
			want[h] = w
			continue
		}
		delete(s.hosts, h) // the pages for it take nothing from the site any more
	}
	for h, w := range want {
		e := s.hosts[h]
		if e == nil {
			e = &entry{}
			s.hosts[h] = e
		}
		e.wants = slices.Clone(w)
		if _, ok := named[h]; ok {
			e.Learned = false // named now: kept while named, seen or not
		}
		if e.Site == nil && e.Tried.IsZero() || !covers(e.Wants, w) {
			e.next = now
		}
	}
	return s.snapshotLocked()
}

// covers reports whether a read of had read all of w.
func covers(had, w []string) bool {
	for _, x := range w {
		if !slices.Contains(had, x) {
			return false
		}
	}
	return true
}

func (s *Store) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Apply is th, the theme of host's pages, with the site's look as th's
// from_site names; th itself while there is none.
func (s *Store) Apply(th *page.Theme, host string) *page.Theme {
	if s == nil || th == nil || len(th.FromSite) == 0 {
		return th
	}
	h := Normalize(host)
	s.mu.RLock()
	e := s.hosts[h]
	var site *page.Site
	if e != nil {
		site = e.Site
	}
	d, ok := s.derived[derivedKey{th, h}]
	s.mu.RUnlock()
	if site == nil {
		return th
	}
	if ok && d.site == site {
		return d.theme
	}
	out := th.WithSite(site)
	s.mu.Lock()
	if len(s.derived) > 10_000 {
		s.derived = map[derivedKey]derivedTheme{}
	}
	s.derived[derivedKey{th, h}] = derivedTheme{site, out}
	s.mu.Unlock()
	return out
}

// Site is what was read for host, nil for nothing.
func (s *Store) Site(host string) *page.Site {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if e := s.hosts[Normalize(host)]; e != nil {
		return e.Site
	}
	return nil
}

// Seen notes that host served a page whose theme is th, for a host whose
// pages take part of the site's look and that Configure was not given. A
// host named meanwhile (added at runtime: named says so) is taken as
// Configure takes it. Any other (under a *.domain, or any name where
// tempeh names no hosts) is learned: one at a time, up to maxLearned,
// and forgotten when not seen for forgetAfter. named is asked only when
// a host would be taken.
func (s *Store) Seen(th *page.Theme, host string, named func(string) bool) {
	if s == nil || th == nil || len(th.FromSite) == 0 {
		return
	}
	h := Normalize(host)
	if h == "" || strings.Contains(h, "*") {
		return
	}
	// Every page load comes here: the read lock decides, and the write lock
	// is taken once an hour for a learned host and once in learnEvery for
	// a new one, however many hosts a client makes up.
	now := s.now()
	s.mu.RLock()
	e, known := s.hosts[h]
	skip := known && (!e.Learned || now.Sub(e.Seen) < time.Hour) || !known && now.Sub(s.learned) < learnEvery
	s.mu.RUnlock()
	if skip {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.hosts[h]; e != nil {
		if e.Learned {
			e.Seen = now
		}
		return
	}
	if now.Sub(s.learned) < learnEvery {
		return
	}
	s.learned = now // a try, learned or not: the next waits
	if named != nil && named(h) {
		s.hosts[h] = &entry{wants: slices.Clone(th.FromSite), next: now}
		s.poke()
		return
	}
	n := 0
	for _, e := range s.hosts {
		if e.Learned {
			n++
		}
	}
	if n >= maxLearned {
		return
	}
	s.hosts[h] = &entry{Learned: true, Seen: now, wants: slices.Clone(th.FromSite), next: now}
	s.poke()
}

// Run reads the hosts due until ctx ends.
func (s *Store) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.runDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

func (s *Store) runDue(ctx context.Context) {
	for ctx.Err() == nil {
		h, wants := s.due()
		if h == "" {
			return
		}
		s.read(ctx, h, wants)
	}
}

// due picks the next host to read and marks it busy; "" for none. It
// forgets learned hosts not seen for a while.
func (s *Store) due() (string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	best := ""
	for h, e := range s.hosts {
		if e.Learned && now.Sub(e.Seen) > forgetAfter {
			delete(s.hosts, h)
			continue
		}
		if e.busy || len(e.wants) == 0 || e.next.After(now) {
			continue
		}
		if best == "" || e.next.Before(s.hosts[best].next) {
			best = h
		}
	}
	if best == "" {
		return "", nil
	}
	e := s.hosts[best]
	e.busy = true
	return best, slices.Clone(e.wants)
}

// read reads host and keeps what it found; a failed read keeps the last
// good one.
func (s *Store) read(ctx context.Context, host string, wants []string) error {
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	site, sources, err := safeRead(rctx, s.get, host, wants)
	cancel()
	s.mu.Lock()
	sn := s.keep(host, wants, site, sources, err)
	s.mu.Unlock()
	s.write(sn)
	return err
}

// keep puts a read's result in place; with s.mu held.
func (s *Store) keep(host string, wants []string, site page.Site, sources map[string]string, err error) *snapshot {
	e := s.hosts[host]
	if e == nil { // configured away meanwhile
		return nil
	}
	now := s.now()
	e.busy, e.Tried = false, now
	if err != nil {
		e.fails++
		e.Error = clip(err.Error(), 300)
		e.next = now.Add(retryAfter(e.fails))
		s.log.Info("site look not read", "host", host, "err", err)
	} else {
		e.fails, e.Error = 0, ""
		e.Site, e.Sources, e.Fetched, e.Wants = &site, sources, now, wants
		// Spread the reads of many hosts over the hour.
		e.next = now.Add(refreshEvery + time.Duration(rand.Int64N(int64(time.Hour))))
	}
	if !covers(wants, e.wants) {
		e.next = now // a reload asked for more while it read
	}
	return s.snapshotLocked()
}

// safeRead is Read, a panic over what a site sent an error: a page no
// parser expected must not stop tempeh.
func safeRead(ctx context.Context, get Getter, host string, wants []string) (site page.Site, sources map[string]string, err error) {
	defer func() {
		if r := recover(); r != nil {
			site, sources, err = page.Site{}, nil, fmt.Errorf("the page could not be read: %v", r)
		}
	}()
	return Read(ctx, get, host, wants)
}

// Why Refresh did not read.
var (
	ErrNotTaken = errors.New("the pages for this host take nothing from the site (pages.from_site)")
	ErrBusy     = errors.New("a read of this host is running")
	ErrTooSoon  = errors.New("read less than half a minute ago: try again in a moment")
)

// Refresh reads host now, as the dashboard asks: at most once in
// minManual.
func (s *Store) Refresh(ctx context.Context, host string) (Status, error) {
	h := Normalize(host)
	s.mu.Lock()
	e := s.hosts[h]
	switch {
	case e == nil || len(e.wants) == 0:
		s.mu.Unlock()
		return Status{Host: h, Wants: []string{}}, ErrNotTaken
	case e.busy:
		s.mu.Unlock()
		return s.Status(h), ErrBusy
	case s.now().Sub(e.Tried) < minManual:
		s.mu.Unlock()
		return s.Status(h), ErrTooSoon
	}
	e.busy = true
	wants := slices.Clone(e.wants)
	s.mu.Unlock()
	err := s.read(ctx, h, wants)
	return s.Status(h), err
}

// Status is what the dashboard shows of a host's read.
type Status struct {
	Host    string            `json:"host"`
	Wants   []string          `json:"wants"`
	Site    *page.Site        `json:"site,omitempty"`
	Sources map[string]string `json:"sources,omitempty"`
	Fetched time.Time         `json:"fetched,omitzero"`
	Tried   time.Time         `json:"tried,omitzero"`
	Next    time.Time         `json:"next,omitzero"`
	Error   string            `json:"error,omitempty"` // of the last read, when it failed
	Learned bool              `json:"learned,omitempty"`
	Busy    bool              `json:"busy,omitempty"`
}

// Status is host's.
func (s *Store) Status(host string) Status {
	h := Normalize(host)
	if s == nil {
		return Status{Host: h, Wants: []string{}}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status(h)
}

func (s *Store) status(h string) Status {
	e := s.hosts[h]
	if e == nil {
		return Status{Host: h, Wants: []string{}}
	}
	return Status{Host: h, Wants: append([]string{}, e.wants...), Site: e.Site, Sources: e.Sources, Fetched: e.Fetched,
		Tried: e.Tried, Next: e.next, Error: e.Error, Learned: e.Learned, Busy: e.busy}
}

// Statuses are every host's, by name.
func (s *Store) Statuses() []Status {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.hosts))
	for h, e := range s.hosts {
		if len(e.wants) > 0 {
			names = append(names, h)
		}
	}
	sort.Strings(names)
	out := make([]Status, 0, len(names))
	for _, h := range names {
		out = append(out, s.status(h))
	}
	return out
}
