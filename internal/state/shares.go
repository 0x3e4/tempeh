package state

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/page"
)

// ShareEntry is a link to the report of one decision, for someone without
// the dashboard. It is kept under the hash of its token: the token itself
// is only ever in the link.
type ShareEntry struct {
	Event      string      `json:"event"`           // the request id; empty for several
	Count      int         `json:"count,omitempty"` // the decisions of a link to several
	Scope      string      `json:"scope,omitempty"` // how they were picked
	Host       string      `json:"host"`
	Detail     string      `json:"detail"`
	Views      int         `json:"views"` // how often it may be opened; 0: until it expires
	Viewed     int         `json:"viewed"`
	LastViewed time.Time   `json:"last_viewed,omitzero"`
	By         string      `json:"by,omitempty"`
	Created    time.Time   `json:"created"`
	Expires    time.Time   `json:"expires"`
	Report     page.Report `json:"report"` // as it was when the link was made
}

// Left is how often the link can still be opened; -1 for any number.
func (e ShareEntry) Left() int {
	if e.Views == 0 {
		return -1
	}
	return max(e.Views-e.Viewed, 0)
}

// open reports whether the link still works at now.
func (e ShareEntry) open(now time.Time) bool {
	return now.Before(e.Expires) && e.Left() != 0
}

// ShareInfo is a link as listed: without its report, under the first 16
// characters of its hash.
type ShareInfo struct {
	ID         string    `json:"id"`
	Event      string    `json:"event"`
	Count      int       `json:"count,omitempty"`
	Scope      string    `json:"scope,omitempty"`
	Host       string    `json:"host"`
	Detail     string    `json:"detail"`
	Views      int       `json:"views"`
	Viewed     int       `json:"viewed"`
	LastViewed time.Time `json:"last_viewed,omitzero"`
	By         string    `json:"by,omitempty"`
	Created    time.Time `json:"created"`
	Expires    time.Time `json:"expires"`
}

// ShareIDLen is how much of a hash names a link in lists and on removal.
const ShareIDLen = 16

// maxShares bounds the links kept at once.
const maxShares = 500

var errTooMany = fmt.Errorf("at most %d shared links at once: withdraw some", maxShares)

// Shares holds the shared links, in a file next to the bans or in a Store
// across hosts. Expired links go when the next one is made.
type Shares struct {
	r      *Records[ShareEntry]
	now    func() time.Time
	missed atomic.Int64 // when a lookup that missed last refreshed (UnixNano)
}

// NewShares loads the links from file if it exists. An empty file name
// keeps them in memory.
func NewShares(file string) (*Shares, error) {
	r, err := newRecords(file, maxShares, func(hash string, e ShareEntry) bool { return len(hash) == 64 && !e.Expires.IsZero() }, nil)
	if err != nil {
		return nil, err
	}
	return &Shares{r: r, now: time.Now}, nil
}

// Add keeps a new link, and drops those that expired.
func (s *Shares) Add(hash string, e ShareEntry) error {
	now := s.now()
	values := map[string]ShareEntry{hash: e}
	return s.r.change(func(m map[string]ShareEntry) ([]string, []string, error) {
		var del []string
		for k, old := range m {
			if !now.Before(old.Expires) {
				delete(m, k)
				del = append(del, k)
			}
		}
		if len(m) >= s.r.max {
			return nil, nil, errTooMany
		}
		m[hash] = e
		return []string{hash}, del, nil
	}, values)
}

// refreshDue reports whether a lookup that missed may refresh: once a
// second at most.
func (s *Shares) refreshDue(now time.Time) bool {
	last := s.missed.Load()
	return now.UnixNano()-last >= int64(time.Second) && s.missed.CompareAndSwap(last, now.UnixNano())
}

// Peek returns the link under hash if it still works, without counting a
// view.
func (s *Shares) Peek(hash string) (ShareEntry, bool) {
	e, ok := s.r.Snapshot()[hash]
	if !ok || !e.open(s.now()) {
		return ShareEntry{}, false
	}
	return e, true
}

// View counts a view of the link under hash and returns it, if it still
// works. With a file, two workers never both get the last view; across
// hosts (a Store), two views at the same moment may.
func (s *Shares) View(hash string) (ShareEntry, bool, error) {
	now := s.now()
	// A link made on another worker a moment ago is only known here after
	// a refresh, and across hosts its views only after one; but a token
	// nobody made refreshes at most once a second, however many come.
	e, there := s.r.Snapshot()[hash]
	if there && !e.open(now) {
		return ShareEntry{}, false, nil // used up or expired: views only grow
	}
	if there && s.r.store != nil || !there && s.refreshDue(now) {
		if err := s.r.Refresh(); err != nil {
			return ShareEntry{}, false, err
		}
		if e, there := s.r.Snapshot()[hash]; !there || !e.open(now) {
			return ShareEntry{}, false, nil
		}
	} else if !there {
		return ShareEntry{}, false, nil
	}
	var got ShareEntry
	ok := false
	values := map[string]ShareEntry{}
	err := s.r.change(func(m map[string]ShareEntry) ([]string, []string, error) {
		e, there := m[hash]
		if !there || !e.open(now) {
			return nil, nil, nil
		}
		e.Viewed++
		e.LastViewed = now
		m[hash], values[hash], got, ok = e, e, e, true
		return []string{hash}, nil, nil
	}, values)
	return got, ok, err
}

// List returns the links that still work and those used up but not yet
// expired, newest first.
func (s *Shares) List() []ShareInfo {
	now := s.now()
	out := make([]ShareInfo, 0)
	for hash, e := range s.r.Snapshot() {
		if !now.Before(e.Expires) {
			continue
		}
		out = append(out, ShareInfo{ID: hash[:ShareIDLen], Event: e.Event, Count: e.Count, Scope: e.Scope, Host: e.Host, Detail: e.Detail,
			Views: e.Views, Viewed: e.Viewed, LastViewed: e.LastViewed, By: e.By, Created: e.Created, Expires: e.Expires})
	}
	slices.SortFunc(out, func(a, b ShareInfo) int { return b.Created.Compare(a.Created) })
	return out
}

// Remove withdraws the link whose hash starts with id. It reports whether
// there was one.
func (s *Shares) Remove(id string) (bool, error) {
	if len(id) < ShareIDLen {
		return false, nil
	}
	for hash := range s.r.Snapshot() {
		if strings.HasPrefix(hash, id) {
			return s.r.Delete(hash)
		}
	}
	return false, nil
}

// Refresh picks up what other workers changed.
func (s *Shares) Refresh() error { return s.r.Refresh() }

// Share moves the links to st, for workers on different hosts.
func (s *Shares) Share(st Store) error { return s.r.Share(st) }

// Pend refuses changes until Share; see Records.Pend.
func (s *Shares) Pend() { s.r.Pend() }

// Gen grows with every change, here or from another worker: the
// dashboard's live stream watches it. A nil Shares has none.
func (x *Shares) Gen() uint64 {
	if x == nil {
		return 0
	}
	return x.r.Gen()
}
