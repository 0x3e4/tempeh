// Package pagescripts keeps an inventory of what a site's pages load and
// where they send data, as the visitors' browsers report it: on a sample
// of HTML page views tempeh sends a Content-Security-Policy that only
// reports (script-src and connect-src 'none'), and the browser tells it of
// every script it ran and every address it sent a request to, also those
// a script loaded in turn, on every page. Nothing is blocked.
//
// A script or a destination on a new origin is what an attacker who got
// code onto a site (or into a script the site loads) shows first: a
// skimmer sending card numbers elsewhere. Once a host's inventory has been
// learned, a new origin that several networks reported is flagged and
// alerted on.
//
// A report is the browser's word, and anyone can send one: reports are
// checked, bounded and counted; one network cannot make an origin new, nor
// learned, on its own; and nothing is acted on but an alert.
package pagescripts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Path is where browsers send the reports: tempeh's own, never forwarded.
const Path = "/.tempeh/csp"

// Kinds of what a page loads.
const (
	Script  = "script"  // a script it ran (script-src)
	Connect = "connect" // an address it sent a request to (connect-src): fetch, XHR, WebSocket, beacon
)

// States of an origin in the inventory.
const (
	Pending = "pending" // not reported by enough networks yet
	New     = "new"     // reported by enough networks once the host was learned: flagged
	Learned = "learned" // reported by enough networks while the host was learned: as it was
	Known   = "known"   // the site's own origin, or confirmed by a person
)

// Options are tempeh.yaml's page_scripts.
type Options struct {
	Enabled bool     `yaml:"enabled" json:"enabled"`
	Hosts   []string `yaml:"hosts" json:"hosts"` // as hosts takes them; empty: every host served
	// Sample: one HTML page view in Sample gets the reporting policy.
	Sample int `yaml:"sample" json:"sample"`
	// Learn: what a host's pages load in its first Learn of reports is
	// how it is; only what comes after is new.
	Learn time.Duration `yaml:"learn" json:"learn"`
	// Confirm: distinct networks (/24, /64) that must report an origin
	// before it counts, learned or new.
	Confirm int `yaml:"confirm" json:"confirm"`
}

// MaxEntries is how many origins a host's inventory holds.
const MaxEntries = 1000

// Defaults and bounds.
const (
	DefaultSample  = 20
	DefaultLearn   = 7 * 24 * time.Hour
	DefaultConfirm = 3

	MaxBody       = 16 << 10 // one report
	AlertsPerHour = 5        // alerts a host, the others are only listed
	perClient     = 60       // reports a client may send a minute
	maxClients    = 10_000
	maxEntries    = MaxEntries
	maxHosts      = 500
	// maxTotal: origins a worker holds over all its hosts, some 3 KB each
	// with their pages and URLs, and as much in the workers' shared
	// inventory: forged reports across every host fill no more.
	maxTotal       = 10_000
	maxPages       = 5
	maxURLs        = 5
	maxNetworks    = 8
	maxOriginBytes = 300
	// maxShared: bytes of entries a worker writes to the workers'
	// inventory with their pages and URLs; past it, an entry goes there
	// without them (under 2 KB), so a worker's fields stay under some
	// 18 MB even when forged, and what each worker reads of every
	// worker's in one reply stays within what tempeh takes of Redis at
	// once (256 MB) for a dozen workers flooded at once.
	maxShared = 2 << 20
	// maxAge: a pending or new origin no network reported for this long
	// is forgotten, and a host with nothing left. Forged origins, which
	// nobody's browser loads, go; what the pages load is reported again.
	maxAge = 30 * 24 * time.Hour
	// newPerNetwork: new origins one network (/24, /64) may add in an
	// hour, over all hosts. A forger needs many networks to fill a host;
	// a page whose visitors report it comes from many.
	newPerNetwork = 100
	// fullEvery: how often a full host is told of at most.
	fullEvery = 24 * time.Hour
	// forgottenFor: how long a note of what a person forgot stays among
	// the workers', for each to forget it too.
	forgottenFor = 24 * time.Hour
	// forgotten is the node part of those notes' fields: no node's name,
	// which a host name gives, starts with a dash.
	forgotten = "-forgotten-"
)

// Check fills in the defaults and checks the bounds.
func (o *Options) Check() error {
	if o.Sample == 0 {
		o.Sample = DefaultSample
	}
	if o.Learn == 0 {
		o.Learn = DefaultLearn
	}
	if o.Confirm == 0 {
		o.Confirm = DefaultConfirm
	}
	switch {
	case o.Sample < 1 || o.Sample > 1_000_000:
		return fmt.Errorf("page_scripts.sample: from 1 (every page view) to 1000000, got %d", o.Sample)
	case o.Learn < time.Hour || o.Learn > 365*24*time.Hour:
		return fmt.Errorf("page_scripts.learn: from 1h to 8760h, got %s", o.Learn)
	case o.Confirm < 1 || o.Confirm > maxNetworks:
		return fmt.Errorf("page_scripts.confirm: from 1 to %d networks, got %d", maxNetworks, o.Confirm)
	}
	return nil
}

// Policy is the header value that has the browser report, and only
// report, every script and every request of the page.
func Policy() string {
	return "script-src 'none'; connect-src 'none'; report-uri " + Path
}

// Entry is one origin a host's pages load from or send to.
type Entry struct {
	Host     string    `json:"host"`
	Kind     string    `json:"kind"`   // Script or Connect
	Origin   string    `json:"origin"` // scheme://host[:port], or inline, eval, data, blob
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Count    int64     `json:"count"`
	State    string    `json:"state"`
	Networks []string  `json:"networks,omitempty"` // hashes of the networks that reported it, up to maxNetworks
	Reports  int       `json:"reported_by,omitempty"`
	Pages    []string  `json:"pages,omitempty"` // paths of the pages it was on
	URLs     []string  `json:"urls,omitempty"`  // what of it was loaded, without the query
	By       string    `json:"by,omitempty"`    // who confirmed it
}

func (e *Entry) id() string { return e.Kind + " " + e.Origin }

// Key names an entry among all hosts'.
func (e *Entry) Key() string { return e.Host + " " + e.id() }

// Shared is the workers' common inventory (a cluster.Set): every worker
// writes its own fields, by its node's name, and reads all: what two
// workers saw of one origin is the sum of both, not the last written.
type Shared interface {
	Load() (map[string]string, int64, error)
	Put(pairs ...string) error
	Delete(fields ...string) error
	// DeleteIf removes each field (field, value, ...) that still holds
	// its value.
	DeleteIf(pairs ...string) error
}

// host is one host's inventory.
type host struct {
	since   time.Time         // its first report: its learning starts
	last    time.Time         // its latest report
	full    time.Time         // when it was told of as full
	entries map[string]*Entry // by kind and origin
	alerts  []time.Time       // within the last hour
}

// Store keeps the inventory.
type Store struct {
	opt    atomic.Pointer[Options]
	shared Shared
	node   string // this worker's fields in shared

	mu      sync.Mutex
	hosts   map[string]*host
	written map[string]time.Time // entry key: when this worker last wrote it to shared
	sizes   map[string]int       // entry key: the bytes it wrote of it
	wrote   int                  // their sum
	minute  int64
	clients map[string]int
	hour    int64
	newBy   map[string]int // new origins a network added this hour

	// OnNew is called once an origin is flagged new, outside the lock, at
	// most AlertsPerHour times an hour for a host.
	OnNew func(Entry)
	// OnFull is called, outside the lock, when a host's inventory is full
	// and a new origin pushed out an old one (or found none to push out):
	// at most once a day for a host. Forged reports may be filling it.
	OnFull func(site string)

	Accepted atomic.Uint64 // reports kept
	Refused  atomic.Uint64 // reports not kept: malformed, another site's, too many
	Flagged  atomic.Uint64 // origins flagged new
	Quiet    atomic.Uint64 // of those, not alerted on: the host's hour was full
}

// NewStore makes a store; shared may be nil, node is this worker's
// (cluster.node).
func NewStore(opt Options, shared Shared, node string) *Store {
	s := &Store{shared: shared, node: strings.ReplaceAll(node, "|", "_"), hosts: map[string]*host{}, written: map[string]time.Time{}, sizes: map[string]int{}, clients: map[string]int{}, newBy: map[string]int{}}
	s.Configure(opt)
	return s
}

// Configure takes up options anew.
func (s *Store) Configure(opt Options) {
	if opt.Check() != nil { // config.Load checked it; a hand-made one gets the defaults
		opt.Sample, opt.Learn, opt.Confirm = DefaultSample, DefaultLearn, DefaultConfirm
	}
	s.opt.Store(&opt)
}

// Options are the options in effect.
func (s *Store) Options() Options { return *s.opt.Load() }

// report is a report as browsers post it to report-uri.
type report struct {
	CSP struct {
		DocumentURI        string `json:"document-uri"`
		BlockedURI         string `json:"blocked-uri"`
		EffectiveDirective string `json:"effective-directive"`
		ViolatedDirective  string `json:"violated-directive"`
	} `json:"csp-report"`
}

// ErrMalformed: the POST holds no report.
var ErrMalformed = errors.New("not a CSP report")

// Take checks and keeps one report: site is the host it was sent to
// (normalized), network the reporter's /24 or /64 (or its pseudonym),
// client who sent it, for the rate. It reports whether it kept it; a
// report of another site's page, or one past a bound, is not, and is no
// error either: a browser need not be told.
func (s *Store) Take(data []byte, site, network, client string, now time.Time) (bool, error) {
	var r report
	if err := json.Unmarshal(data, &r); err != nil || r.CSP.DocumentURI == "" {
		s.Refused.Add(1)
		return false, ErrMalformed
	}
	c := r.CSP
	doc, err := url.Parse(c.DocumentURI)
	if err != nil || doc.Scheme != "https" && doc.Scheme != "http" || strings.TrimSuffix(strings.ToLower(doc.Hostname()), ".") != site {
		s.Refused.Add(1)
		return false, nil
	}
	kind := kindOf(c.EffectiveDirective, c.ViolatedDirective)
	origin := originOf(c.BlockedURI, doc)
	if kind == "" || origin == "" || !s.allow(client, now) {
		s.Refused.Add(1)
		return false, nil
	}
	page := doc.EscapedPath()
	if page == "" {
		page = "/"
	}
	page = clip(page, 200)
	loaded := ""
	if u, err := url.Parse(strings.TrimSpace(c.BlockedURI)); err == nil && u.Host != "" {
		u.RawQuery, u.Fragment, u.User = "", "", nil
		loaded = clip(u.String(), 300)
	}
	o := s.opt.Load()
	var flagged *Entry
	var gone, goneSites []string
	alert, full := false, false
	s.mu.Lock()
	h := s.hosts[site]
	if h == nil {
		if len(s.hosts) >= maxHosts {
			old, keys := s.evictHost()
			if old == "" {
				s.mu.Unlock()
				s.Refused.Add(1)
				return false, nil
			}
			gone, goneSites = keys, []string{old}
		}
		h = &host{since: now, entries: map[string]*Entry{}}
		s.hosts[site] = h
	}
	if now.After(h.last) {
		h.last = now
	}
	id := kind + " " + origin
	e := h.entries[id]
	if e == nil {
		if !s.newFrom(hashOf(network), now) {
			s.mu.Unlock()
			s.forget(gone, goneSites)
			s.Refused.Add(1)
			return false, nil
		}
		if len(h.entries) >= maxEntries {
			if now.Sub(h.full) >= fullEvery {
				h.full, full = now, true
			}
			old := h.evict(o.Confirm)
			if old == nil {
				s.mu.Unlock()
				s.forget(gone, goneSites)
				s.tellFull(site, full)
				s.Refused.Add(1)
				return false, nil
			}
			gone = append(gone, old.Key())
		} else if s.entryCount() >= maxTotal {
			old := s.evictAny(o.Confirm)
			if old == nil {
				s.mu.Unlock()
				s.forget(gone, goneSites)
				s.Refused.Add(1)
				return false, nil
			}
			gone = append(gone, old.Key())
		}
		e = &Entry{Host: site, Kind: kind, Origin: origin, First: now, State: Pending}
		if isOwn(origin, site) {
			e.State = Known
		}
		h.entries[id] = e
	}
	e.Count++
	if now.After(e.Last) {
		e.Last = now
	}
	e.Pages = addOne(e.Pages, page, maxPages)
	if loaded != "" {
		e.URLs = addOne(e.URLs, loaded, maxURLs)
	}
	e.Networks = addOne(e.Networks, hashOf(network), maxNetworks)
	changed := e.Count == 1
	if e.State == Pending && len(e.Networks) >= o.Confirm {
		changed = true
		// Confirmed while the host was learned: as it was. A forged origin
		// sent then from one network stays pending, and is new later.
		if now.Sub(h.since) < o.Learn {
			e.State = Learned
		} else {
			e.State = New
			cp := *e
			flagged = &cp
			alert = h.alert(now)
		}
	}
	s.mu.Unlock()
	s.forget(gone, goneSites)
	s.tellFull(site, full)
	s.Accepted.Add(1)
	s.share(e, changed, now)
	if flagged != nil {
		s.Flagged.Add(1)
		if !alert {
			s.Quiet.Add(1)
		} else if s.OnNew != nil {
			s.OnNew(*flagged)
		}
	}
	return true, nil
}

// evict drops an entry for a new one and returns it: the oldest pending
// one that fewer than confirm networks reported, so a flood of forged
// origins pushes out its own kind first; else the oldest pending, then
// new, then learned one. A full inventory never refuses a new origin,
// which is what it is there to see, while it holds one a person did not
// confirm; what was learned goes last. Caller holds mu.
func (h *host) evict(confirm int) *Entry {
	var oldest *Entry
	for _, e := range h.entries {
		if e.State != Known && (oldest == nil || evictsFirst(e, oldest, confirm)) {
			oldest = e
		}
	}
	if oldest != nil {
		delete(h.entries, oldest.id())
	}
	return oldest
}

// evictsFirst reports whether a goes before b when one must make room:
// pending ones fewer than confirm networks reported first, then pending,
// new and learned ones; of alike, the one reported longest ago.
func evictsFirst(a, b *Entry, confirm int) bool {
	order := func(e *Entry) int {
		if e.State == Pending && len(e.Networks) < confirm {
			return -1
		}
		return rank(e.State) // pending, new, learned
	}
	return order(a) < order(b) || order(a) == order(b) && a.Last.Before(b.Last)
}

// entryCount is how many origins the worker holds; caller holds mu.
func (s *Store) entryCount() int {
	n := 0
	for _, h := range s.hosts {
		n += len(h.entries)
	}
	return n
}

// evictAny drops an entry of any host for a new one, as host.evict picks
// it, once the worker holds maxTotal: forged origins spread over every
// host push out their own kind. nil when only confirmed ones are left.
// Caller holds mu.
func (s *Store) evictAny(confirm int) *Entry {
	var oldest *Entry
	var from *host
	for _, h := range s.hosts {
		for _, e := range h.entries {
			if e.State != Known && (oldest == nil || evictsFirst(e, oldest, confirm)) {
				oldest, from = e, h
			}
		}
	}
	if oldest != nil {
		delete(from.entries, oldest.id())
	}
	return oldest
}

// evictHost drops a host for a new one and returns it and the keys of its
// entries: the one reported longest ago of those whose pages showed
// nothing yet beyond pending origins. A host that learned, or holds an
// origin flagged or confirmed, stays: its learning must not start again.
// "" when there is none. Caller holds mu.
func (s *Store) evictHost() (string, []string) {
	site := ""
	var oldest *host
	for name, h := range s.hosts {
		settled := false
		for _, e := range h.entries {
			if e.State != Pending {
				settled = true
				break
			}
		}
		if !settled && (oldest == nil || h.last.Before(oldest.last)) {
			site, oldest = name, h
		}
	}
	if oldest == nil {
		return "", nil
	}
	keys := make([]string, 0, len(oldest.entries))
	for _, e := range oldest.entries {
		keys = append(keys, e.Key())
	}
	delete(s.hosts, site)
	return site, keys
}

// forget drops entries (by key) and hosts this worker no longer keeps from
// what it wrote, and from the workers' inventory.
func (s *Store) forget(keys, sites []string) {
	if len(keys) == 0 && len(sites) == 0 {
		return
	}
	s.mu.Lock()
	fields := make([]string, 0, len(keys)+len(sites))
	for _, k := range keys {
		s.unwrite(k)
		fields = append(fields, s.node+"|"+k)
	}
	for _, site := range sites {
		fields = append(fields, s.node+"|since "+site)
	}
	s.mu.Unlock()
	if s.shared != nil {
		_ = s.shared.Delete(fields...)
	}
}

// newFrom counts a new origin a network reports, within newPerNetwork an
// hour. Past maxClients networks in the hour, a new one is let through
// uncounted: what so many networks report is worth seeing, and refusing
// it would let forged reports from 10,000 networks blind the inventory
// for the hour; maxTotal bounds what it adds. Caller holds mu.
func (s *Store) newFrom(network string, now time.Time) bool {
	if h := now.Unix() / 3600; h != s.hour {
		s.hour, s.newBy = h, map[string]int{}
	}
	n, seen := s.newBy[network]
	switch {
	case n >= newPerNetwork:
		return false
	case seen || len(s.newBy) < maxClients:
		s.newBy[network] = n + 1
	}
	return true
}

// tellFull tells of a full host, if it is time to.
func (s *Store) tellFull(site string, now bool) {
	if now && s.OnFull != nil {
		s.OnFull(site)
	}
}

// Forget drops an origin from a host's inventory, here and, with Redis,
// on every worker: one forged reports put there, or one the pages no
// longer load. Reported again, it comes back as any new origin. It
// reports whether the inventory had it.
func (s *Store) Forget(site, kind, origin string, now time.Time) bool {
	id := kind + " " + origin
	s.mu.Lock()
	h := s.hosts[site]
	var e *Entry
	if h != nil {
		e = h.entries[id]
		delete(h.entries, id)
	}
	s.mu.Unlock()
	if e == nil {
		return false
	}
	s.forget([]string{e.Key()}, nil)
	s.tombstone("origin "+e.Key(), now)
	return true
}

// ForgetHost drops every origin of a host's inventory no person marked
// known, here and on every worker: what forged reports filled it with.
// Its learning is not started again: what comes after is new. It reports
// whether the inventory has the host, and how many origins it dropped.
func (s *Store) ForgetHost(site string, now time.Time) (bool, int) {
	s.mu.Lock()
	keys := s.forgetHost(site, now)
	s.mu.Unlock()
	if keys == nil {
		return false, 0
	}
	s.forget(keys, nil)
	s.tombstone("host "+site, now)
	return true, len(keys)
}

// forgetHost drops a host's origins no person marked known and no network
// reported after at; caller holds mu. It returns their keys, not nil when
// the host is there.
func (s *Store) forgetHost(site string, at time.Time) []string {
	h := s.hosts[site]
	if h == nil {
		return nil
	}
	keys := []string{}
	for id, e := range h.entries {
		if e.State != Known && !e.Last.After(at) {
			keys = append(keys, e.Key())
			delete(h.entries, id)
		}
	}
	return keys
}

// tombstone tells the other workers what a person forgot.
func (s *Store) tombstone(what string, now time.Time) {
	if s.shared == nil {
		return
	}
	t, _ := json.Marshal(now)
	_ = s.shared.Put(forgotten+"|"+what, string(t))
}

// stale says whether an entry is one to forget: pending or new, and no
// network reported it for maxAge.
func stale(e *Entry, now time.Time) bool {
	return (e.State == Pending || e.State == New) && now.Sub(e.Last) >= maxAge
}

// Tidy forgets the pending and new origins no network reported for
// maxAge, and the hosts with nothing left, here and in what this worker
// wrote to the workers' inventory.
func (s *Store) Tidy(now time.Time) {
	var keys, sites []string
	s.mu.Lock()
	for site, h := range s.hosts {
		for id, e := range h.entries {
			if stale(e, now) {
				keys = append(keys, e.Key())
				delete(h.entries, id)
			}
		}
		if len(h.entries) == 0 && now.Sub(h.since) >= maxAge && now.Sub(h.last) >= maxAge {
			sites = append(sites, site)
			delete(s.hosts, site)
		}
	}
	s.mu.Unlock()
	s.forget(keys, sites)
}

// alert counts one against the host's hour; caller holds mu.
func (h *host) alert(now time.Time) bool {
	h.alerts = slices.DeleteFunc(h.alerts, func(t time.Time) bool { return now.Sub(t) >= time.Hour })
	if len(h.alerts) >= AlertsPerHour {
		return false
	}
	h.alerts = append(h.alerts, now)
	return true
}

// isOwn reports whether origin is the site's own, on any scheme or port.
func isOwn(origin, site string) bool {
	_, rest, ok := strings.Cut(origin, "://")
	if !ok {
		return false
	}
	if !strings.HasPrefix(rest, "[") {
		rest, _, _ = strings.Cut(rest, ":")
	}
	return rest == site
}

// kindOf is what a directive reports: a script or a request.
func kindOf(effective, violated string) string {
	d := effective
	if d == "" {
		d, _, _ = strings.Cut(violated, " ")
	}
	switch strings.ToLower(d) {
	case "script-src", "script-src-elem", "script-src-attr":
		return Script
	case "connect-src":
		return Connect
	}
	return ""
}

// originOf is the origin a blocked URI names: scheme://host[:port], or
// one of the words browsers report for what has none.
func originOf(blocked string, doc *url.URL) string {
	b := strings.ToLower(strings.TrimSpace(blocked))
	switch b {
	case "":
		return ""
	case "inline", "eval", "wasm-eval", "trusted-types-sink", "data", "blob":
		return b
	case "self":
		return strings.ToLower(doc.Scheme + "://" + doc.Host)
	}
	if s, _, ok := strings.Cut(b, ":"); ok && (s == "data" || s == "blob") {
		return s
	}
	u, err := url.Parse(strings.TrimSpace(blocked))
	if err != nil || u.Host == "" {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "http", "wss", "ws":
	default:
		return ""
	}
	if !hostLike(strings.ToLower(u.Hostname())) {
		return ""
	}
	o := strings.ToLower(u.Scheme + "://" + u.Host)
	if len(o) > maxOriginBytes {
		return ""
	}
	return o
}

// hostLike says whether h is a host name of letters, digits, dots and
// dashes (an IDN as its xn-- form), or an IP address: what an origin shows
// on the dashboard and in alerts, nothing that could be read as markup
// there.
func hostLike(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	if h == "" {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte("pagescripts " + s))
	return hex.EncodeToString(h[:6])
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// addOne adds v to list, as a set of at most max.
func addOne(list []string, v string, max int) []string {
	if v == "" || slices.Contains(list, v) || len(list) >= max {
		return list
	}
	return append(list, v)
}

// allow counts a report against its client's minute.
func (s *Store) allow(client string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := now.Unix() / 60; m != s.minute {
		s.minute = m
		clear(s.clients)
	}
	n, seen := s.clients[client]
	if n >= perClient || !seen && len(s.clients) >= maxClients {
		return false
	}
	s.clients[client] = n + 1
	return true
}

// share writes an entry to the workers' inventory: at once when it is new
// or its state changed, else at most every ten minutes.
func (s *Store) share(e *Entry, changed bool, now time.Time) {
	if s.shared == nil {
		return
	}
	s.mu.Lock()
	key := e.Key()
	if !changed && now.Sub(s.written[key]) < 10*time.Minute {
		s.mu.Unlock()
		return
	}
	s.written[key] = now
	data := encode(e)
	if s.wrote-s.sizes[key]+len(data) > maxShared && (len(e.Pages) > 0 || len(e.URLs) > 0) {
		bare := *e
		bare.Pages, bare.URLs = nil, nil
		data = encode(&bare)
	}
	s.wrote += len(data) - s.sizes[key]
	s.sizes[key] = len(data)
	var since []byte
	if h := s.hosts[e.Host]; h != nil {
		since, _ = json.Marshal(h.since)
	}
	s.mu.Unlock()
	_ = s.shared.Put(s.node+"|"+key, string(data), s.node+"|since "+e.Host, string(since))
}

// unwrite notes that this worker's field of an entry is gone from the
// workers' inventory; caller holds mu.
func (s *Store) unwrite(key string) {
	delete(s.written, key)
	s.wrote -= s.sizes[key]
	delete(s.sizes, key)
}

// encode is v as JSON without HTML's escapes: a page's path or a URL
// takes as many bytes as it has, not six for each & of a forged one.
func encode(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// Sync reads what the other workers wrote, keeping the most of both.
func (s *Store) Sync() error {
	if s.shared == nil {
		return nil
	}
	fields, _, err := s.shared.Load()
	if err != nil {
		return err
	}
	// What a person forgot on any worker: gone here too, unless a network
	// reported it since. The note itself goes after forgottenFor.
	now := time.Now()
	var old []string
	origins, sites := map[string]time.Time{}, map[string]time.Time{}
	for f, v := range fields {
		node, k, _ := strings.Cut(f, "|")
		if node != forgotten {
			continue
		}
		delete(fields, f)
		var t time.Time
		if json.Unmarshal([]byte(v), &t) != nil || now.Sub(t) >= forgottenFor {
			old = append(old, f, v)
		} else if key, ok := strings.CutPrefix(k, "origin "); ok {
			origins[key] = t
		} else if site, ok := strings.CutPrefix(k, "host "); ok {
			sites[site] = t
		}
	}
	// What no network reported for maxAge goes from the workers'
	// inventory too, whoever wrote it (a worker that is gone included),
	// unless it was written anew since; and so does what was forgotten.
	var mine []string // of this worker's fields, those taken out
	for f, v := range fields {
		node, k, _ := strings.Cut(f, "|")
		var e Entry
		if strings.HasPrefix(k, "since ") || json.Unmarshal([]byte(v), &e) != nil {
			continue
		}
		t, byOrigin := origins[k]
		ht, byHost := sites[e.Host]
		if stale(&e, now) || byOrigin && !e.Last.After(t) || byHost && e.State != Known && !e.Last.After(ht) {
			old = append(old, f, v)
			delete(fields, f)
			if node == s.node {
				mine = append(mine, k)
			}
		}
	}
	if len(old) > 0 {
		_ = s.shared.DeleteIf(old...)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range mine {
		s.unwrite(k)
	}
	// What this worker wrote before it started, counted against maxShared
	// as what it writes now.
	for f, v := range fields {
		node, k, _ := strings.Cut(f, "|")
		if _, counted := s.sizes[k]; node == s.node && !counted && !strings.HasPrefix(k, "since ") {
			s.sizes[k] = len(v)
			s.wrote += len(v)
		}
	}
	var keys []string
	for key, t := range origins {
		site, id, _ := strings.Cut(key, " ")
		if h := s.hosts[site]; h != nil {
			if e := h.entries[id]; e != nil && !e.Last.After(t) {
				delete(h.entries, id)
				keys = append(keys, key)
			}
		}
	}
	for site, t := range sites {
		keys = append(keys, s.forgetHost(site, t)...)
	}
	for _, k := range keys {
		s.unwrite(k)
	}
	for _, f := range slices.Sorted(maps.Keys(fields)) { // the hosts' since first
		_, k, _ := strings.Cut(f, "|")
		if site, ok := strings.CutPrefix(k, "since "); ok {
			var t time.Time
			if json.Unmarshal([]byte(fields[f]), &t) == nil {
				s.mergeSince(site, t)
			}
		}
	}
	room := maxTotal - s.entryCount()
	for f, v := range fields {
		_, k, _ := strings.Cut(f, "|")
		if strings.HasPrefix(k, "since ") {
			continue
		}
		var e Entry
		if json.Unmarshal([]byte(v), &e) == nil && e.Key() == k {
			s.merge(&e, &room)
		}
	}
	return nil
}

// mergeSince takes a host's first report from elsewhere; caller holds mu.
func (s *Store) mergeSince(site string, t time.Time) *host {
	if site == "" || t.IsZero() {
		return nil
	}
	h := s.hosts[site]
	if h == nil {
		if len(s.hosts) >= maxHosts {
			return nil
		}
		h = &host{since: t, entries: map[string]*Entry{}}
		s.hosts[site] = h
	}
	if t.Before(h.since) {
		h.since = t
	}
	return h
}

// merge takes an entry from elsewhere in, an origin not held here only
// while room (what more the worker may hold, of maxTotal) lasts; caller
// holds mu.
func (s *Store) merge(e *Entry, room *int) {
	if e.Host == "" || e.Origin == "" || rank(e.State) < 0 || e.Kind != Script && e.Kind != Connect {
		return
	}
	h := s.hosts[e.Host]
	if h == nil {
		if h = s.mergeSince(e.Host, e.First); h == nil {
			return
		}
	}
	have := h.entries[e.id()]
	if have == nil {
		if len(h.entries) >= maxEntries || *room <= 0 {
			return
		}
		*room--
		have = &Entry{Host: e.Host, Kind: e.Kind, Origin: e.Origin, First: e.First, Last: e.Last, State: Pending}
		h.entries[e.id()] = have
	}
	if e.First.Before(have.First) {
		have.First = e.First
	}
	if e.Last.After(have.Last) {
		have.Last = e.Last
	}
	if have.Last.After(h.last) {
		h.last = have.Last
	}
	have.Count = max(have.Count, e.Count)
	for _, n := range e.Networks {
		have.Networks = addOne(have.Networks, n, maxNetworks)
	}
	for _, p := range e.Pages {
		have.Pages = addOne(have.Pages, p, maxPages)
	}
	for _, u := range e.URLs {
		have.URLs = addOne(have.URLs, u, maxURLs)
	}
	// A state only moves on: pending to learned or new, any to known.
	if rank(e.State) > rank(have.State) {
		have.State, have.By = e.State, e.By
	}
}

// rank orders the states by how far they moved on.
func rank(state string) int {
	switch state {
	case Pending:
		return 0
	case New:
		return 1
	case Learned:
		return 2
	case Known:
		return 3
	}
	return -1
}

// shown orders the states for a reader: the new first.
func shown(state string) int {
	switch state {
	case New:
		return 0
	case Pending:
		return 1
	case Learned:
		return 2
	}
	return 3
}

// Confirm marks an origin as the site's: no longer new. It reports
// whether the inventory has it.
func (s *Store) Confirm(site, kind, origin, by string, now time.Time) bool {
	s.mu.Lock()
	var e *Entry
	if h := s.hosts[site]; h != nil {
		e = h.entries[kind+" "+origin]
	}
	if e == nil {
		s.mu.Unlock()
		return false
	}
	e.State, e.By = Known, clip(by, 100)
	s.mu.Unlock()
	s.share(e, true, now)
	return true
}

// Summary is a host's inventory: the new first, then pending, learned,
// known.
type Summary struct {
	Host     string    `json:"host"`
	Since    time.Time `json:"since"` // its first report
	Learning bool      `json:"learning"`
	Learned  time.Time `json:"learned"` // when its learning ends, or ended
	New      int       `json:"new"`
	// Full: it holds as many origins as it can; a new one pushes out an
	// old one (or, all of them known, is refused).
	Full    bool    `json:"full,omitempty"`
	Entries []Entry `json:"entries"`
}

// Summaries are the hosts' inventories, those with new origins first.
func (s *Store) Summaries(now time.Time) []Summary {
	o := s.opt.Load()
	s.mu.Lock()
	out := make([]Summary, 0, len(s.hosts))
	for site, h := range s.hosts {
		sm := Summary{Host: site, Since: h.since, Learning: now.Sub(h.since) < o.Learn, Learned: h.since.Add(o.Learn),
			Full: len(h.entries) >= maxEntries, Entries: make([]Entry, 0, len(h.entries))}
		for _, e := range h.entries {
			cp := *e
			cp.Reports, cp.Networks = len(e.Networks), nil // only their number matters to a reader
			cp.Pages, cp.URLs = slices.Clone(e.Pages), slices.Clone(e.URLs)
			if e.State == New {
				sm.New++
			}
			sm.Entries = append(sm.Entries, cp)
		}
		out = append(out, sm)
	}
	s.mu.Unlock()
	for i := range out {
		slices.SortFunc(out[i].Entries, func(a, b Entry) int {
			if r := shown(a.State) - shown(b.State); r != 0 {
				return r
			}
			if a.Kind != b.Kind {
				return strings.Compare(a.Kind, b.Kind)
			}
			return strings.Compare(a.Origin, b.Origin)
		})
	}
	slices.SortFunc(out, func(a, b Summary) int {
		if (a.New > 0) != (b.New > 0) {
			if a.New > 0 {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Host, b.Host)
	})
	return out
}

// NewCount is how many origins are flagged new, over all hosts.
func (s *Store) NewCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, h := range s.hosts {
		for _, e := range h.entries {
			if e.State == New {
				n++
			}
		}
	}
	return n
}

// snapshot is what is kept between runs.
type snapshot struct {
	Since   map[string]time.Time `json:"since"`
	Entries []Entry              `json:"entries"`
}

// Snapshot is the inventory as JSON.
func (s *Store) Snapshot() ([]byte, error) {
	s.mu.Lock()
	sn := snapshot{Since: make(map[string]time.Time, len(s.hosts)), Entries: []Entry{}}
	for site, h := range s.hosts {
		sn.Since[site] = h.since
		for _, e := range h.entries {
			sn.Entries = append(sn.Entries, *e)
		}
	}
	s.mu.Unlock()
	slices.SortFunc(sn.Entries, func(a, b Entry) int { return strings.Compare(a.Key(), b.Key()) })
	return encode(sn), nil
}

// Restore merges a snapshot in.
func (s *Store) Restore(data []byte) error {
	var sn snapshot
	if err := json.Unmarshal(data, &sn); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, site := range slices.Sorted(maps.Keys(sn.Since)) {
		s.mergeSince(site, sn.Since[site])
	}
	room := maxTotal - s.entryCount()
	for i := range sn.Entries {
		s.merge(&sn.Entries[i], &room)
	}
	return nil
}
