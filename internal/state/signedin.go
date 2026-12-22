package state

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/netguard"
)

// SignedInFrom is when someone signed in to the dashboard last used it from
// an address.
type SignedInFrom struct {
	At time.Time `json:"at"`
}

const (
	// signedInEvery is how often an address is written down again while in
	// use.
	signedInEvery = time.Hour
	// SignedInFor is how long it counts after that: a day after its last
	// use, which was up to signedInEvery later than written down.
	SignedInFor = 24*time.Hour + signedInEvery
	// signedInRetry is how long after a write that failed the next is tried.
	signedInRetry = time.Minute
	// maxSignedIn bounds the table; those longest out of use go first.
	maxSignedIn = 1000
)

// SignedIn keeps where people use the dashboard from, an IPv6 one by its
// /64, for a day: what is never handed on to a CDN as banned (edge_push),
// as whoever could lift the ban would be the one locked out. Next to the
// bans, or in Redis with cluster.redis; the addresses as they are, with
// privacy.addresses: pseudonymize too, or they could not be held against a
// range. A nil SignedIn keeps nothing.
type SignedIn struct {
	r     *Records[SignedInFrom]
	now   func() time.Time
	mu    sync.Mutex
	tried map[string]time.Time // when this worker last set out to write one
}

// NewSignedIn loads the table from file if it exists ("" keeps it in
// memory).
func NewSignedIn(file string) (*SignedIn, error) {
	r, err := newRecords(file, maxSignedIn, func(key string, f SignedInFrom) bool {
		p, err := netip.ParsePrefix(key)
		return err == nil && p == p.Masked() && !f.At.IsZero()
	}, nil)
	if err != nil {
		return nil, err
	}
	return &SignedIn{r: r, now: time.Now, tried: map[string]time.Time{}}, nil
}

// Due reports whether someone's use of the dashboard from addr is to be
// written down (Keep), and as what: once an hour for each address, and
// only one on the internet, as no other is handed on.
func (s *SignedIn) Due(addr netip.Addr) (netip.Prefix, bool) {
	if s == nil || !addr.IsValid() {
		return netip.Prefix{}, false
	}
	p, now := OffenderKey(addr.Unmap()), s.now()
	key := p.String()
	if f, ok := s.r.Snapshot()[key]; ok && now.Sub(f.At).Abs() < signedInEvery || netguard.PublicPrefix(p) != "" {
		return netip.Prefix{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, at := range s.tried {
		if now.Sub(at).Abs() >= signedInRetry {
			delete(s.tried, k)
		}
	}
	if _, ok := s.tried[key]; ok {
		return netip.Prefix{}, false
	}
	s.tried[key] = now
	return p, true
}

// Keep writes down that someone uses the dashboard from p, as Due named it.
func (s *SignedIn) Keep(p netip.Prefix) error {
	now := s.now()
	entry := map[string]SignedInFrom{p.String(): {At: now.UTC()}}
	return s.r.change(func(m map[string]SignedInFrom) (put, del []string, err error) {
		del = dropOld(m, now)
		if _, there := m[p.String()]; !there && len(m) >= maxSignedIn {
			oldest := ""
			for k, f := range m {
				if oldest == "" || f.At.Before(m[oldest].At) {
					oldest = k
				}
			}
			delete(m, oldest)
			del = append(del, oldest)
		}
		m[p.String()] = entry[p.String()]
		return []string{p.String()}, del, nil
	}, entry)
}

// dropOld takes those out of use for SignedInFor out of m, and one from
// the future of a clock since set right.
func dropOld(m map[string]SignedInFrom, now time.Time) []string {
	var del []string
	for k, f := range m {
		if now.Sub(f.At).Abs() > SignedInFor {
			del = append(del, k)
			delete(m, k)
		}
	}
	return del
}

// Prune drops the addresses out of use for a day; it writes only when
// there are such. None goes sooner when edge_push is turned off: another
// worker may have it on, or not have been reloaded yet.
func (s *SignedIn) Prune() error {
	if s == nil {
		return nil
	}
	now, due := s.now(), false
	for _, f := range s.r.Snapshot() {
		due = due || now.Sub(f.At).Abs() > SignedInFor
	}
	if !due {
		return nil
	}
	return s.r.change(func(m map[string]SignedInFrom) (put, del []string, err error) {
		return nil, dropOld(m, now), nil
	}, nil)
}

// From are the addresses, sorted.
func (s *SignedIn) From() []netip.Prefix {
	if s == nil {
		return nil
	}
	now := s.now()
	var out []netip.Prefix
	for k, f := range s.r.Snapshot() {
		if p, err := netip.ParsePrefix(k); err == nil && now.Sub(f.At).Abs() <= SignedInFor {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, netip.Prefix.Compare)
	return out
}

// Pend, Share and Refresh are those of the shared tables (Records).
func (s *SignedIn) Pend()                { s.r.Pend() }
func (s *SignedIn) Share(st Store) error { return s.r.Share(st) }
func (s *SignedIn) Refresh() error       { return s.r.Refresh() }
