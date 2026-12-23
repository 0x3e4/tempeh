package cdnlist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

const userAgent = "tempeh (+https://github.com/0x3e4/tempeh)"

// soonEvery is how often a CDN's list is fetched early at the most: a
// request proven to come through it from an address its list does not
// know asks for one.
const soonEvery = 10 * time.Minute

// maxFailed is the longest reason a list was not taken that is kept.
const maxFailed = 300

// Lists are the ranges a worker fetched while it runs, next to those
// built in: the last good list of each CDN it refreshes. They only add to
// the built-in ranges, never take one away, and are kept in a cache file
// so a restart starts from them.
type Lists struct {
	cache   string
	sources []Source
	client  *http.Client
	names   []string                  // the CDNs refreshed: those whose proof is required
	builtIn map[string][]netip.Prefix // every CDN's built-in ranges, for overlaps

	mu     sync.RWMutex
	lists  map[string]list // by CDN
	failed map[string]string

	soon     chan string
	soonMu   sync.Mutex
	lastSoon map[string]time.Time
}

type list struct {
	Fetched  time.Time      `json:"fetched"`
	Prefixes []netip.Prefix `json:"prefixes"`

	addrs  map[netip.Addr]bool // the single addresses of Prefixes
	ranges []netip.Prefix      // the rest
}

func newList(fetched time.Time, ps []netip.Prefix) list {
	l := list{Fetched: fetched, Prefixes: ps, addrs: map[netip.Addr]bool{}}
	for _, p := range ps {
		if p.IsSingleIP() {
			l.addrs[p.Addr()] = true
		} else {
			l.ranges = append(l.ranges, p)
		}
	}
	return l
}

func (l list) holds(a netip.Addr) bool {
	if l.addrs[a] {
		return true
	}
	for _, p := range l.ranges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// New returns the lists of the CDNs names (refreshed), with every CDN's
// built-in ranges; cacheFile may be "".
func New(cacheFile string, names []string, builtIn map[string][]netip.Prefix) *Lists {
	return &Lists{cache: cacheFile, sources: Sources, client: Client(time.Minute), names: slices.Clone(names), builtIn: builtIn,
		lists: map[string]list{}, failed: map[string]string{}, soon: make(chan string, 1), lastSoon: map[string]time.Time{}}
}

// Name is the CDN whose fetched list holds a, "" for none.
func (l *Lists) Name(a netip.Addr) string {
	if l == nil {
		return ""
	}
	a = a.Unmap()
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, n := range l.names {
		if l.lists[n].holds(a) {
			return n
		}
	}
	return ""
}

// Load reads the cache file: the lists of the CDNs refreshed, checked as a
// download is. A list refused is reported, and the others are taken.
func (l *Lists) Load() error {
	if l == nil || l.cache == "" {
		return nil
	}
	data, err := os.ReadFile(l.cache)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cached := map[string]list{}
	if err := json.Unmarshal(data, &cached); err != nil {
		return fmt.Errorf("%s: %w", l.cache, err)
	}
	// A CDN's list refused leaves the others' taken.
	var errs []error
	for _, n := range l.names {
		c, ok := cached[n]
		if !ok {
			continue
		}
		if err := l.acceptable(n, c.Prefixes, l.others(n)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %s: %w", l.cache, n, err))
			continue
		}
		l.mu.Lock()
		l.lists[n] = newList(c.Fetched, c.Prefixes)
		l.mu.Unlock()
	}
	return errors.Join(errs...)
}

// others are the ranges of every CDN but name, built in and fetched.
func (l *Lists) others(name string) map[string][]netip.Prefix {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := map[string][]netip.Prefix{}
	for n, b := range l.builtIn {
		if n != name {
			out[n] = append(slices.Clone(b), l.lists[n].Prefixes...)
		}
	}
	return out
}

// acceptable checks a list of the CDN name against the rules a download
// meets, and against every other CDN's ranges (others).
func (l *Lists) acceptable(name string, ps []netip.Prefix, others map[string][]netip.Prefix) error {
	i := slices.IndexFunc(l.sources, func(s Source) bool { return s.Name == name })
	if i < 0 {
		return fmt.Errorf("no CDN %q", name)
	}
	if most := maxRanges(len(l.builtIn[name])); len(ps) > most {
		return fmt.Errorf("%d ranges, more than the %d a list may have", len(ps), most)
	}
	raw := make([]string, len(ps))
	for i, p := range ps {
		raw[i] = p.String()
	}
	if _, err := Check(raw, l.sources[i].Min); err != nil {
		return err
	}
	if err := withinSpace(ps, l.builtIn[name]); err != nil {
		return err
	}
	others[name] = ps
	if o := Overlap(others); o != "" {
		return errors.New(o)
	}
	return nil
}

// maxRanges is the most a fetched list may hold, for builtIn ranges built
// in: growth is measured against these, so a list cannot grow a little
// at every refresh until it slows every request down.
func maxRanges(builtIn int) int { return 4*builtIn + 100 }

// A fetched range may be maxWider bits wider than the CDN's widest range
// built in, of its family, and a fetched list may cover maxSpace times the
// addresses its ranges built in do, and a /16 (IPv4) or a /32 (IPv6) more.
// Of a family it has no range built in of, a list may hold that /16 or
// /32 alone.
// Counting ranges alone would let a list of a CDN built in as single
// addresses hold thousands of /12s: most of the IPv4 space, which tempeh
// would then never ban on its own.
const (
	maxWider = 2
	maxSpace = 4
)

// withinSpace checks the width of each range of ps and the addresses all
// of them cover, by family, against the CDN's ranges built in.
func withinSpace(ps, builtIn []netip.Prefix) error {
	for _, v4 := range []bool{true, false} {
		family, bits, spare := "IPv4", 32, 16
		if !v4 {
			family, bits, spare = "IPv6", 128, 32
		}
		widest, built := bits, new(big.Int)
		for _, p := range builtIn {
			if p.Addr().Is4() == v4 {
				widest = min(widest, p.Bits())
				built.Add(built, size(p))
			}
		}
		none := built.Sign() == 0
		if none {
			widest = spare + maxWider // none built in: the spare space alone
		}
		most := new(big.Int).Mul(built, big.NewInt(maxSpace))
		most.Add(most, new(big.Int).Lsh(big.NewInt(1), uint(bits-spare)))
		covered := new(big.Int)
		for _, p := range ps {
			if p.Addr().Is4() != v4 {
				continue
			}
			switch {
			case p.Bits() < widest-maxWider && none:
				return fmt.Errorf("%s is wider than a /%d, the most a list may hold of %s, of which none is built in", p, widest-maxWider, family)
			case p.Bits() < widest-maxWider:
				return fmt.Errorf("%s is wider than a /%d, %d bits more than the widest %s range built in", p, widest-maxWider, maxWider, family)
			}
			covered.Add(covered, size(p))
		}
		if covered.Cmp(most) > 0 {
			return fmt.Errorf("%s addresses of %s, more than the %s a list may cover: %d times those built in and a /%d", count(covered), family, count(most), maxSpace, spare)
		}
	}
	return nil
}

// count is n in digits, or as a power of two where that is shorter to
// read (IPv6).
func count(n *big.Int) string {
	if n.BitLen() <= 40 {
		return n.String()
	}
	f, _ := new(big.Float).SetInt(n).Float64()
	return fmt.Sprintf("about 2^%.1f", math.Log2(f))
}

// size is the number of addresses of p.
func size(p netip.Prefix) *big.Int {
	return new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits()))
}

// Refresh fetches the lists of the CDNs refreshed. A list that fails its
// checks, or has less than half the ranges or more than twice as many of
// the last list and those built in (GuardBuiltIn), is not taken: the last
// good one stays.
func (l *Lists) Refresh(ctx context.Context, names ...string) {
	if l == nil {
		return
	}
	if len(names) == 0 {
		names = l.names
	}
	for _, n := range names {
		if !slices.Contains(l.names, n) {
			continue
		}
		i := slices.IndexFunc(l.sources, func(s Source) bool { return s.Name == n })
		if i < 0 {
			continue
		}
		ps, err := Get(ctx, l.client, l.sources[i], userAgent)
		if err == nil {
			l.mu.RLock()
			before := len(l.lists[n].Prefixes)
			l.mu.RUnlock()
			if before == 0 {
				before = len(l.builtIn[n])
			}
			// Measured against the last list and those built in: one list
			// forged or cut short must not keep the CDN's own out for ever.
			err = GuardBuiltIn(len(ps), before, len(l.builtIn[n]))
		}
		if err == nil {
			err = l.acceptable(n, ps, l.others(n))
		}
		l.mu.Lock()
		if err != nil {
			why := err.Error()
			if len(why) > maxFailed {
				why = why[:maxFailed] + "…"
			}
			l.failed[n] = why
		} else {
			delete(l.failed, n)
			l.lists[n] = newList(time.Now().UTC(), ps)
		}
		l.mu.Unlock()
	}
	l.save()
}

func (l *Lists) save() {
	if l.cache == "" {
		return
	}
	l.mu.RLock()
	data, err := json.Marshal(l.lists)
	l.mu.RUnlock()
	if err == nil && len(data) > 2 {
		_ = state.WriteFileAtomic(l.cache, data, 0o640)
	}
}

// Soon asks for the list of the CDN name early, at most once in
// soonEvery: a request proven to come through it came from an address
// its list does not know. It reports whether it asked.
func (l *Lists) Soon(name string) bool {
	if l == nil || !slices.Contains(l.names, name) {
		return false
	}
	l.soonMu.Lock()
	if time.Since(l.lastSoon[name]) < soonEvery {
		l.soonMu.Unlock()
		return false
	}
	l.lastSoon[name] = time.Now()
	l.soonMu.Unlock()
	select {
	case l.soon <- name:
	default:
	}
	return true
}

// Run refreshes the lists every interval, a little earlier or later each
// time so workers do not all ask at once, and early on Soon, until ctx
// ends.
func (l *Lists) Run(ctx context.Context, every time.Duration, log *slog.Logger) {
	if l == nil || len(l.names) == 0 {
		return
	}
	refresh := func(names ...string) {
		l.Refresh(ctx, names...)
		for n, err := range l.Status().failures() {
			log.Warn("CDN address list not updated: the last good one stays", "proxy", n, "err", err)
		}
	}
	refresh()
	for {
		t := time.NewTimer(every - every/10 + rand.N(every/5+1))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case n := <-l.soon:
			t.Stop()
			refresh(n)
		case <-t.C:
			refresh()
		}
	}
}

// Status is what the lists hold, by CDN refreshed.
type Status []ListStatus

// ListStatus is one CDN's list.
type ListStatus struct {
	Proxy   string    `json:"proxy"`
	BuiltIn int       `json:"built_in"`         // ranges built in
	Fetched int       `json:"fetched"`          // ranges of the last good download
	Updated time.Time `json:"updated,omitzero"` // when that came
	Failed  string    `json:"failed,omitempty"` // why the last try was not taken
}

func (s Status) failures() map[string]string {
	out := map[string]string{}
	for _, l := range s {
		if l.Failed != "" {
			out[l.Proxy] = l.Failed
		}
	}
	return out
}

// Status is what the lists hold.
func (l *Lists) Status() Status {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	var out Status
	for _, n := range l.names {
		out = append(out, ListStatus{Proxy: n, BuiltIn: len(l.builtIn[n]), Fetched: len(l.lists[n].Prefixes),
			Updated: l.lists[n].Fetched, Failed: l.failed[n]})
	}
	return out
}

// Tried reports whether each list is there, from the cache or fetched, or
// could not be had: before that, Prefixes may lack ranges that are only a
// moment away.
func (l *Lists) Tried() bool {
	if l == nil {
		return true
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, n := range l.names {
		if l.lists[n].Fetched.IsZero() && l.failed[n] == "" {
			return false
		}
	}
	return true
}

// Prefixes are the ranges of every list fetched, for what must never be
// banned as a CDN's address is not.
func (l *Lists) Prefixes() []netip.Prefix {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	var out []netip.Prefix
	for _, n := range l.names {
		out = append(out, l.lists[n].Prefixes...)
	}
	return out
}
