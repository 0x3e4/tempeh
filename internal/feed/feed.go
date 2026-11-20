// Package feed loads lists of addresses other people keep, such as
// Spamhaus DROP or the Tor exits, for rules to ask about: client.feeds names
// the lists a client is on. A list says nothing by itself; a rule decides
// what being on it means.
package feed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/netguard"
)

// Source is a list: downloaded from URL, or read from File.
type Source struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
	File string `yaml:"file"`
	// Key names a key tempeh holds that the list's server wants with each
	// download, so the URL carries none: greynoise sends GreyNoise's key
	// (TEMPEH_GREYNOISE_KEY, or the one set on the dashboard) as its key
	// header, to a greynoise.io address only.
	Key string `yaml:"key,omitempty"`
	// URLSecret: the link holds a token of its own (a GreyNoise Block
	// list's tokenized URL), so it is kept as a secret (feeds.url.<name>,
	// set on the dashboard), never in tempeh.yaml; url holds it without the
	// token, for people to read (Shown).
	URLSecret bool `yaml:"url_secret,omitempty"`
	// Preset names a list a service's definition offers (intel), as
	// <service>/<list>: its URL, key and format come from there, so a
	// definition that changes brings its lists along. Fields set here win.
	Preset string `yaml:"preset,omitempty"`
	// How to read it: lines (the default), csv or json (see Format).
	Format string            `yaml:"format,omitempty"`
	Column string            `yaml:"column,omitempty"`
	Items  string            `yaml:"items,omitempty"`
	Where  map[string]string `yaml:"where,omitempty"`
	// Rule is what the configuration found for Key in the service's
	// definition: where the key goes and how. Never from a file.
	Rule *KeyRule `yaml:"-"`
	// Hosts are where a link of the account's own (a preset's own list) may
	// lead, redirects included; from the definition, never from a file.
	Hosts []string `yaml:"-"`
}

// KeyRule is how a service takes its key: in a header, or in the URL's
// path ({key}), and to which hosts only.
type KeyRule struct {
	Header string
	InPath bool
	Hosts  []string
	Env    string // the variable that sets it, for the error that it is not set
	Title  string // the service's name, for people
}

// builtinKeys are the rules for a Source made without a configuration
// (tests, tools): GreyNoise's, as its definition has it.
var builtinKeys = map[string]KeyRule{KeyGreyNoise: {Header: "key", Hosts: []string{"greynoise.io"}, Env: "TEMPEH_GREYNOISE_KEY", Title: "GreyNoise"}}

func (s Source) rule() *KeyRule {
	if s.Rule != nil {
		return s.Rule
	}
	if r, ok := builtinKeys[s.Key]; ok {
		return &r
	}
	return nil
}

// Allows reports whether the key may go to host.
func (r *KeyRule) Allows(host string) bool { return HostWithin(host, r.Hosts) }

// HostWithin reports whether host is one of hosts or below one. A host
// that is not plain ASCII is never within: Go lowercases "İ" to an ASCII
// "i" for the comparison, but net/http dials the name's IDNA form, which
// is another domain. A trailing dot is the same name.
func HostWithin(host string, hosts []string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 || host[i] <= ' ' {
			return false
		}
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	for _, h := range hosts {
		if h != "" && (host == h || strings.HasSuffix(host, "."+h)) {
			return true
		}
	}
	return false
}

// format is how the list is read.
func (s Source) format() Format {
	return Format{Kind: s.Format, Column: s.Column, Items: s.Items, Where: s.Where}
}

// same reports whether two sources are the same list, fetched and read the
// same way: what decides the fetch and the parse, not the service's title
// or the variable its key comes from, so that a reload changing only those
// keeps the list as it is.
func (s Source) same(o Source) bool {
	rule := func(r *KeyRule) any {
		if r == nil {
			return nil
		}
		return [3]any{r.Header, r.InPath, strings.Join(r.Hosts, " ")}
	}
	return s.Name == o.Name && s.URL == o.URL && s.File == o.File && s.Key == o.Key && s.URLSecret == o.URLSecret &&
		s.Preset == o.Preset && s.Format == o.Format && s.Column == o.Column && s.Items == o.Items &&
		maps.Equal(s.Where, o.Where) && rule(s.Rule) == rule(o.Rule) && slices.Equal(s.Hosts, o.Hosts)
}

// identity names the list as fetched and read, for its copy on disk: a list
// added again under the same name but from elsewhere does not take the old
// one's copy.
func (s Source) identity() string {
	where := make([]string, 0, len(s.Where))
	for k, v := range s.Where {
		where = append(where, k+"="+v)
	}
	slices.Sort(where)
	sum := sha256.Sum256([]byte(strings.Join([]string{s.URL, s.File, s.Key, s.Format, s.Column, s.Items, strings.Join(where, "&")}, "\x00")))
	return hex.EncodeToString(sum[:6])
}

// TokenURL reports whether a list's link carries a secret of its own: a
// user and password, a query (?token=, ?key=), or a path segment after
// token (GreyNoise's /blocklists/token/<token>).
func TokenURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if u.User != nil || u.RawQuery != "" {
		return true
	}
	parts := strings.Split(u.Path, "/")
	for i := 1; i < len(parts); i++ {
		if p := strings.ToLower(parts[i-1]); (p == "token" || p == "tokens") && parts[i] != "" {
			return true
		}
	}
	return false
}

// Shown is a list's link as it may be shown and logged: without a user,
// a query or a fragment, and with "…" for the segment after token.
func Shown(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	parts := strings.Split(u.Path, "/")
	for i := 1; i < len(parts); i++ {
		if p := strings.ToLower(parts[i-1]); (p == "token" || p == "tokens") && parts[i] != "" {
			parts[i] = "…"
		}
	}
	u.Path, u.RawPath = strings.Join(parts, "/"), ""
	// The ellipsis and {key} (where a service's key goes) as themselves, not escaped.
	return strings.NewReplacer("%E2%80%A6", "…", "%7Bkey%7D", "{key}").Replace(u.String())
}

// KeyGreyNoise is the key of GreyNoise's lists (GreyNoise Block).
const KeyGreyNoise = "greynoise"

// maxBytes and maxEntries bound what a list can cost. A list is
// attacker-shaped if its source is compromised: minBits refuses entries
// that name a large part of the internet (0.0.0.0/0 would put every client
// on it), and a list that shrinks below half is refused as broken.
const (
	maxBytes   = 64 << 20
	maxEntries = 2_000_000
	minBits4   = 8
	minBits6   = 16
	// minShrinkCheck: a list with fewer entries may shrink below half.
	minShrinkCheck = 100
)

var (
	validName    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	validService = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`) // a service's id, as intel takes it
)

// KeySpot stands in for {key} while a URL is checked: a word no real URL
// has, so that where it lands (path, host, query) is known for certain.
const KeySpot = "tempeh-key-placeholder-4d9b"

// Check validates a source.
func (s Source) Check() error {
	if !validName.MatchString(s.Name) {
		return fmt.Errorf("feeds: name %q: lowercase letters, digits, - and _", s.Name)
	}
	if (s.URL == "") == (s.File == "") {
		return fmt.Errorf("feeds: %s: set url or file", s.Name)
	}
	if s.URL != "" && !strings.HasPrefix(s.URL, "https://") {
		return fmt.Errorf("feeds: %s: url must be https:// (a list decides about clients); use file for others", s.Name)
	}
	inPath := strings.Contains(s.URL, "{key}")
	if s.Key == "" {
		if inPath {
			return fmt.Errorf("feeds: %s: {key} in the url, but no key: name the service's (key: ...)", s.Name)
		}
	} else {
		r := s.rule()
		u, err := url.Parse(strings.ReplaceAll(s.URL, "{key}", KeySpot))
		switch {
		case r == nil && !validService.MatchString(s.Key):
			// Not a service's name: perhaps the key itself, pasted here. The
			// error goes to the log, the audit log and alerts: never quote it.
			return fmt.Errorf("feeds: %s: key: names the service whose key tempeh sends (such as abusech), not the key itself: set that under service keys or its variable", s.Name)
		case r == nil:
			return fmt.Errorf("feeds: %s: key: %q: no service of that name takes a key (integrations)", s.Name, s.Key)
		case s.URL == "" || err != nil:
			return fmt.Errorf("feeds: %s: key: %s goes with a url", s.Name, s.Key)
		case !r.Allows(u.Hostname()):
			return fmt.Errorf("feeds: %s: key: %s is sent to %s only, not to %s", s.Name, s.Key, strings.Join(r.Hosts, ", "), u.Hostname())
		case u.Query().Has("key") || u.User != nil:
			return fmt.Errorf("feeds: %s: leave the key out of the url: with key: %s tempeh sends it", s.Name, s.Key)
		case inPath && !r.InPath:
			return fmt.Errorf("feeds: %s: %s takes its key in a header, not in the url ({key})", s.Name, s.Key)
		case inPath && (strings.Contains(u.Host+u.RawQuery+u.Fragment, KeySpot) || !strings.Contains(u.EscapedPath(), KeySpot)):
			// In the host it would go to DNS, into the TLS handshake and into
			// every error that names the address.
			return fmt.Errorf("feeds: %s: {key} goes in the url's path only", s.Name)
		case !inPath && r.Header == "":
			return fmt.Errorf("feeds: %s: %s takes its key in the url: put {key} in its path", s.Name, s.Key)
		}
	}
	if err := s.format().Check(); err != nil {
		return fmt.Errorf("feeds: %s: %w", s.Name, err)
	}
	return nil
}

// span is a range of addresses, both ends included.
type span struct{ from, to netip.Addr }

type list struct {
	spans   []span
	entries int
	updated time.Time
}

func (l *list) has(addr netip.Addr) bool {
	i := sort.Search(len(l.spans), func(i int) bool { return l.spans[i].from.Compare(addr) > 0 })
	return i > 0 && l.spans[i-1].to.Compare(addr) >= 0
}

// lastAddr is the last address of a masked prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As16()
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a := netip.AddrFrom16(b)
	if p.Addr().Is4() {
		return a.Unmap()
	}
	return a
}

// build sorts prefixes and joins the ones that touch.
func build(prefixes []netip.Prefix, updated time.Time) *list {
	spans := make([]span, 0, len(prefixes))
	for _, p := range prefixes {
		p = p.Masked()
		spans = append(spans, span{p.Addr(), lastAddr(p)})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].from.Compare(spans[j].from) < 0 })
	out := spans[:0]
	for _, s := range spans {
		if n := len(out); n > 0 && s.from.Is4() == out[n-1].from.Is4() && s.from.Compare(out[n-1].to) <= 0 {
			if s.to.Compare(out[n-1].to) > 0 {
				out[n-1].to = s.to
			}
			continue
		}
		out = append(out, s)
	}
	return &list{spans: slices.Clip(out), entries: len(prefixes), updated: updated}
}

var jsonCIDR = regexp.MustCompile(`"cidr"\s*:\s*"([^"]+)"`)

// Parse reads a list: one address or prefix per line, with # or ; comments
// and anything after the first word ignored, as Spamhaus, FireHOL and the
// Tor project write them, or lines of JSON with a "cidr" field, as Spamhaus
// also does. A file without one address is not a list, whatever else it is
// (an error page, usually), unless it holds nothing but comments.
func Parse(r io.Reader) ([]netip.Prefix, error) {
	var out []netip.Prefix
	comments, others := 0, 0
	sc := lineScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			comments++
			continue
		}
		if m := jsonCIDR.FindStringSubmatch(line); m != nil {
			line = m[1]
		}
		if i := strings.IndexAny(line, "#; \t"); i >= 0 {
			line = line[:i]
		}
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			a, aerr := netip.ParseAddr(line)
			if aerr != nil || a.Zone() != "" {
				others++
				continue
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4() && p.Bits() < minBits4 || p.Addr().Is6() && p.Bits() < minBits6 {
			return nil, fmt.Errorf("%s is wider than /%d (IPv4) or /%d (IPv6)", p, minBits4, minBits6)
		}
		if len(out) == maxEntries {
			return nil, fmt.Errorf("more than %d entries", maxEntries)
		}
		out = append(out, p)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	// Nothing but comments is an empty list (Feodo Tracker's, at times);
	// lines that are no address, and no comments either, an error page.
	if len(out) == 0 && (others > 0 || comments == 0) {
		return nil, errors.New("no addresses in it")
	}
	return out, nil
}

// Status is a list as it stands.
type Status struct {
	Name    string    `json:"name"`
	Entries int       `json:"entries"`
	Updated time.Time `json:"updated,omitzero"`
	Error   string    `json:"error,omitempty"` // of the last try; the last good list stays
}

// Set holds the lists. Match is called for every request.
type Set struct {
	dir     string // keeps the last good copies across restarts
	every   time.Duration
	client  *http.Client
	log     *slog.Logger
	lists   atomic.Pointer[map[string]*list]
	changed chan struct{} // Update added a list to fetch now
	rekeyed chan string   // a key changed: fetch the lists that use it now
	// Secret returns the value of a key a list names (Source.Key), "" if
	// unset; set before Run.
	Secret  func(name string) string
	mu      sync.Mutex // sources and errs; and swapping lists
	sources []Source
	errs    map[string]string
	gen     atomic.Uint64 // one more with every change to the lists or their state
}

// Gen grows with every change to the lists, their entries or their errors:
// the dashboard's live stream watches it.
func (s *Set) Gen() uint64 {
	if s == nil {
		return 0
	}
	return s.gen.Load()
}

// New loads the copies kept in dir, so the lists work from the first request.
func New(sources []Source, every time.Duration, dir string, log *slog.Logger) *Set {
	s := &Set{sources: slices.Clone(sources), dir: dir, every: every, log: log, errs: map[string]string{},
		changed: make(chan struct{}, 1), rekeyed: make(chan string, 4),
		client: &http.Client{Timeout: 2 * time.Minute, CheckRedirect: httpsOnly, Transport: guarded()}}
	m := map[string]*list{}
	for _, src := range sources {
		if l := s.cached(src); l != nil {
			m[src.Name] = l
		}
	}
	s.lists.Store(&m)
	return s
}

// guarded is the transport lists come through. A list's address can be set
// on the dashboard, so it reaches no further than a route set there may
// (netguard): not tempeh itself, not the cloud's instance metadata.
func guarded() http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: netguard.Control}
	t.DialContext = d.DialContext
	return t
}

// cached is the copy of src kept in dir; nil without one.
func (s *Set) cached(src Source) *list {
	path := s.cachePath(src)
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		// A copy from before copies were named after their source; the next
		// download writes the new one and takes this one out.
		path = filepath.Join(s.dir, src.Name+".txt")
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil
	}
	p, err := ParseFormat(data, src.format())
	if err != nil {
		return nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	return build(p, st.ModTime())
}

// Update takes up the lists as the configuration names them now (a
// reload). A list that stays the same keeps what it holds; a new one starts
// from the copy kept in dir, if any, and is fetched at once; one whose
// address changed is fetched at once from the new one; a removed one is
// gone, and no client is on it any more.
func (s *Set) Update(sources []Source) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.gen.Add(1)
	before := map[string]Source{}
	for _, src := range s.sources {
		before[src.Name] = src
	}
	cur := *s.lists.Load()
	m := map[string]*list{}
	fetch := false
	for _, src := range sources {
		old, had := before[src.Name]
		switch {
		case had && old.same(src) && cur[src.Name] != nil:
			m[src.Name] = cur[src.Name]
		case had && old.same(src):
			fetch = true // not fetched yet: try again now
		case had: // another address: what the old one said no longer counts
			if l := s.cached(src); l != nil && old.identity() != src.identity() {
				m[src.Name] = l // one fetched under this identity before
			}
			fetch = true
		default:
			if l := s.cached(src); l != nil {
				m[src.Name] = l
			}
			fetch = true
		}
	}
	keep := map[string]string{}
	for _, src := range sources {
		if e, ok := s.errs[src.Name]; ok && before[src.Name].same(src) {
			keep[src.Name] = e
		}
	}
	// The copies of lists taken out, or now fetched from elsewhere, go: a
	// list added again later under the same name starts afresh.
	now := map[string]string{}
	for _, src := range sources {
		now[src.Name] = s.cachePath(src)
	}
	for name, src := range before {
		if p := s.cachePath(src); p != "" && now[name] != p {
			_ = os.Remove(p)
			_ = os.Remove(filepath.Join(s.dir, name+".txt"))
		}
	}
	s.sources, s.errs = slices.Clone(sources), keep
	s.lists.Store(&m)
	if fetch {
		select {
		case s.changed <- struct{}{}:
		default:
		}
	}
}

// named reports whether src is still one of the lists, as it was.
func (s *Set) named(src Source) bool {
	return slices.ContainsFunc(s.sources, src.same)
}

// cachePath is where the last good copy of src is kept: by its name and
// what it is fetched from and how it is read (identity).
func (s *Set) cachePath(src Source) string {
	if s.dir == "" {
		return ""
	}
	return filepath.Join(s.dir, src.Name+"."+src.identity()+".txt")
}

// Match names the lists addr is on. A nil Set names none.
func (s *Set) Match(addr netip.Addr) []string {
	if s == nil || !addr.IsValid() {
		return nil
	}
	addr = addr.Unmap()
	var out []string
	for name, l := range *s.lists.Load() {
		if l.has(addr) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// Status lists the lists, in the order of the configuration.
func (s *Set) Status() []Status {
	if s == nil {
		return nil
	}
	m := *s.lists.Load()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Status, 0, len(s.sources))
	for _, src := range s.sources {
		st := Status{Name: src.Name, Error: s.errs[src.Name]}
		if l := m[src.Name]; l != nil {
			st.Entries, st.Updated = l.entries, l.updated
		}
		out = append(out, st)
	}
	return out
}

func (s *Set) fetch(ctx context.Context, src Source) ([]byte, error) {
	if src.File != "" {
		return os.ReadFile(src.File)
	}
	target := src.URL
	if src.URLSecret { // the whole link, its token in it, is a secret
		if s.Secret != nil {
			target = s.Secret("url:" + src.Name)
		}
		switch {
		case target == "" || target == src.URL:
			return nil, fmt.Errorf("its link is kept as a secret, and none is set: add the list again on the dashboard")
		case !strings.HasPrefix(target, "https://"):
			return nil, fmt.Errorf("its link must be https://")
		}
	}
	var key string
	var rule *KeyRule
	if src.Key != "" {
		if rule = src.rule(); rule == nil {
			return nil, fmt.Errorf("no service named %s takes a key", src.Key)
		}
		if s.Secret != nil {
			key = s.Secret(src.Key)
		}
		if key == "" {
			env, name := rule.Env, rule.Title
			if env == "" {
				env = "its variable"
			}
			if name == "" {
				name = src.Key
			}
			return nil, fmt.Errorf("%s's key is not set: under service keys on the dashboard (configure > integrations), or %s", name, env)
		}
		if strings.Contains(target, "{key}") {
			if !rule.InPath { // Check refused it already
				return nil, fmt.Errorf("%s takes no key in its url", src.Key)
			}
			target = strings.ReplaceAll(target, "{key}", url.PathEscape(key))
		}
		// The key goes along with every redirect, so each is checked too.
		ctx = context.WithValue(ctx, keyHosts{}, rule)
	}
	if len(src.Hosts) > 0 {
		// A link of the account's own: there, and its redirects, too.
		ctx = context.WithValue(ctx, linkHosts{}, src.Hosts)
	}
	// Whatever goes wrong, the error is shown and logged: never with the key.
	scrub := func(err error) error {
		if err == nil || key == "" {
			return err
		}
		msg := strings.NewReplacer(url.PathEscape(key), "{key}", key, "{key}").Replace(err.Error())
		return errors.New(msg)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		return nil, scrub(withoutURL(err))
	}
	req.Header.Set("User-Agent", "tempeh feed")
	if len(src.Hosts) > 0 && !HostWithin(req.URL.Hostname(), src.Hosts) {
		return nil, fmt.Errorf("its link must lead to %s", strings.Join(src.Hosts, ", "))
	}
	if rule != nil {
		if !rule.Allows(req.URL.Hostname()) { // Check refused it already; a key never leaves its hosts
			return nil, fmt.Errorf("the %s key goes to %s only", src.Key, strings.Join(rule.Hosts, ", "))
		}
		if rule.Header != "" && !strings.Contains(src.URL, "{key}") {
			req.Header.Set(rule.Header, key)
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, scrub(withoutURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err == nil && len(data) > maxBytes {
		err = fmt.Errorf("larger than %d MB", maxBytes>>20)
	}
	return data, scrub(err)
}

// refresh updates one list. On any failure the last good one stays.
func (s *Set) refresh(ctx context.Context, src Source) error {
	data, err := s.fetch(ctx, src)
	if err != nil {
		return err
	}
	p, err := ParseFormat(data, src.format())
	if err != nil {
		return err
	}
	s.mu.Lock()
	if !s.named(src) { // taken out, or given another address, while it downloaded
		s.mu.Unlock()
		return nil
	}
	before := (*s.lists.Load())[src.Name]
	// A list that shrinks below half is taken for broken, unless it is a
	// small one: Feodo Tracker holds a handful, and empties when they go.
	if before != nil && src.URL != "" && before.entries >= minShrinkCheck && 2*len(p) < before.entries {
		s.mu.Unlock()
		return fmt.Errorf("only %d entries, %d before: refused as broken", len(p), before.entries)
	}
	m := map[string]*list{}
	for k, v := range *s.lists.Load() {
		m[k] = v
	}
	m[src.Name] = build(p, time.Now())
	s.lists.Store(&m)
	s.mu.Unlock()
	if s.log != nil && (before == nil || before.entries != len(p)) {
		was := 0
		if before != nil {
			was = before.entries
		}
		s.log.Info("feed updated", "feed", src.Name, "entries", len(p), "before", was)
	}
	if path := s.cachePath(src); path != "" {
		if err := os.MkdirAll(s.dir, 0o750); err != nil {
			return err
		}
		// Workers share the directory: each writes a file of its own.
		f, err := os.CreateTemp(s.dir, src.Name+".*.new")
		if err != nil {
			return err
		}
		_, werr := f.Write(data)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr == nil {
			werr = os.Chmod(f.Name(), 0o640)
		}
		if werr != nil {
			os.Remove(f.Name())
			return werr
		}
		if err := os.Rename(f.Name(), path); err != nil {
			return err
		}
		_ = os.Remove(filepath.Join(s.dir, src.Name+".txt")) // a copy named the old way
	}
	return nil
}

// keyHosts carries a request's key rule to its redirects, linkHosts the
// hosts a link of the account's own may lead to.
type (
	keyHosts  struct{}
	linkHosts struct{}
)

// httpsOnly refuses a redirect away from https, and one that would carry a
// key to another host: Go sends a header such as key on with a redirect.
// A link of the account's own (a token in it) stays on its hosts, and no
// redirect tells the next host where it came from (Referer).
func httpsOnly(req *http.Request, via []*http.Request) error {
	req.Header.Del("Referer")
	if req.URL.Scheme != "https" {
		return fmt.Errorf("redirected to %s, not https", req.URL.Scheme)
	}
	if r, ok := req.Context().Value(keyHosts{}).(*KeyRule); ok && !r.Allows(req.URL.Hostname()) {
		return fmt.Errorf("redirected to %s with the key: refused", req.URL.Hostname())
	}
	if hosts, ok := req.Context().Value(linkHosts{}).([]string); ok && !HostWithin(req.URL.Hostname(), hosts) {
		return fmt.Errorf("redirected to %s, away from the list's own: refused", req.URL.Hostname())
	}
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	return nil
}

// withoutURL drops the URL from a request error: a list's URL may carry its
// key, and the error is shown in the status and the dashboard.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

// Refresh updates every list once.
func (s *Set) Refresh(ctx context.Context) { s.refreshAll(ctx, false) }

// refreshAll updates the lists, or with missing only those that hold
// nothing yet (just added).
func (s *Set) refreshAll(ctx context.Context, missing bool) {
	s.mu.Lock()
	sources := slices.Clone(s.sources)
	s.mu.Unlock()
	for _, src := range sources {
		if missing && (*s.lists.Load())[src.Name] != nil {
			continue
		}
		err := s.refresh(ctx, src)
		s.mu.Lock()
		if !s.named(src) {
			s.mu.Unlock()
			continue
		}
		if err != nil {
			s.errs[src.Name] = err.Error()
		} else {
			delete(s.errs, src.Name)
		}
		s.gen.Add(1)
		s.mu.Unlock()
		if err != nil && s.log != nil {
			s.log.Warn("feed not updated, the last good list stays", "feed", src.Name, "err", err)
		}
	}
}

// Run keeps the lists current until ctx ends, and fetches a list Update
// added at once.
func (s *Set) Run(ctx context.Context) {
	s.Refresh(ctx)
	t := time.NewTicker(s.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Refresh(ctx)
		case <-s.changed:
			s.refreshAll(ctx, true)
		case key := <-s.rekeyed:
			s.refreshKeyed(ctx, key)
		}
	}
}

// Rekeyed says that the key name changed (set, replaced or taken out): the
// lists that use it are fetched again at once, not at the next round.
func (s *Set) Rekeyed(name string) {
	if s == nil {
		return
	}
	select {
	case s.rekeyed <- name:
	default:
	}
}

// refreshKeyed updates the lists that use the key name.
func (s *Set) refreshKeyed(ctx context.Context, name string) {
	s.mu.Lock()
	var keyed []Source
	for _, src := range s.sources {
		if src.Key == name || src.URLSecret && name == "url:"+src.Name {
			keyed = append(keyed, src)
		}
	}
	s.mu.Unlock()
	for _, src := range keyed {
		err := s.refresh(ctx, src)
		s.mu.Lock()
		if s.named(src) {
			if err != nil {
				s.errs[src.Name] = err.Error()
			} else {
				delete(s.errs, src.Name)
			}
			s.gen.Add(1)
		}
		s.mu.Unlock()
	}
}

// Sources are the lists as configured, in their order.
func (s *Set) Sources() []Source {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.sources)
}
