package state

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
)

// CachePurge asks every worker to drop what its cache keeps of a host, or
// of the paths under a prefix there.
type CachePurge struct {
	ID   string    `json:"id"`
	Host string    `json:"host"`           // normalized; "*" every host
	Path string    `json:"path,omitempty"` // a prefix of the visitor's path; "" all of the host
	By   string    `json:"by,omitempty"`
	At   time.Time `json:"at"`
}

// The bounds of the purges kept: a worker applies each it has not, on its
// next sync, and one that comes up later has nothing kept to purge.
const (
	maxCachePurges = 1000
	cachePurgeFor  = time.Hour
	maxPurgePath   = 1024
)

// ErrPurge says a purge is not one.
var ErrPurge = errors.New("a purge names a host (or *) and, if it likes, a path starting with /")

// CachePurges are the purges of the last hour, in a file next to the bans
// that all workers share, or in Redis with workers on several hosts.
type CachePurges struct {
	r   *Records[CachePurge]
	now func() time.Time
}

// NewCachePurges loads the purges from file if it exists ("" keeps them
// in memory).
func NewCachePurges(file string) (*CachePurges, error) {
	r, err := newRecords(file, maxCachePurges, func(id string, p CachePurge) bool {
		return p.ID == id && validPurge(p)
	}, nil)
	if err != nil {
		return nil, err
	}
	return &CachePurges{r: r, now: time.Now}, nil
}

func validPurge(p CachePurge) bool {
	return p.Host != "" && len(p.Host) <= 253 && !strings.ContainsAny(p.Host, " /\x00") &&
		(p.Path == "" || strings.HasPrefix(p.Path, "/") && len(p.Path) <= maxPurgePath && !strings.ContainsRune(p.Path, 0))
}

// Add records a purge for every worker, and drops those older than an
// hour.
func (c *CachePurges) Add(p CachePurge) (CachePurge, error) {
	if !validPurge(p) {
		return p, ErrPurge
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	p.ID, p.At = hex.EncodeToString(b), c.now().UTC()
	// Those older than an hour go, and with the table full the oldest:
	// every worker applied them long ago. One change for all of it.
	old := slices.SortedFunc(maps.Values(c.r.Snapshot()), func(a, b CachePurge) int { return a.At.Compare(b.At) })
	var drop []string
	for i, o := range old {
		if c.now().Sub(o.At) > cachePurgeFor || len(old)-i >= maxCachePurges {
			drop = append(drop, o.ID)
		}
	}
	return p, c.r.Swap(drop, map[string]CachePurge{p.ID: p})
}

// List returns the purges of the last hour, the newest first.
func (c *CachePurges) List() []CachePurge {
	out := []CachePurge{}
	if c == nil {
		return out
	}
	for _, p := range c.r.Snapshot() {
		if c.now().Sub(p.At) <= cachePurgeFor {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b CachePurge) int { return b.At.Compare(a.At) })
	return out
}

// Refresh picks up what other workers purged.
func (c *CachePurges) Refresh() error { return c.r.Refresh() }

// Share moves the purges to st, for workers on different hosts.
func (c *CachePurges) Share(st Store) error { return c.r.Share(st) }

// Pend refuses purges until Share; see Records.Pend.
func (c *CachePurges) Pend() { c.r.Pend() }
