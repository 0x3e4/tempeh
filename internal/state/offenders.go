package state

import (
	"net/netip"
	"strings"
	"time"
)

// Offence is what tempeh remembers of a client it banned for its
// reputation (state.offender_bans): how many bans in a row, and when the
// last one ends. A client that keeps clear of trouble for the forget time
// after that starts over.
type Offence struct {
	Count int       `json:"count"`
	Until time.Time `json:"until"`
}

// OffenderReason starts the reason of a ban tempeh made for a client's
// reputation: lifting one lets the client start over (see Offenders).
const OffenderReason = "repeat offender: "

// maxOffenders bounds the clients remembered; when it is full, those whose
// time to be forgotten has come go first.
const maxOffenders = 20000

// Offenders remembers the clients banned for their reputation, by address
// (an IPv6 client by its /64), so the next ban lasts twice as long. Kept
// next to bans.json, or in Redis with cluster.redis.
type Offenders struct {
	r      *Records[Offence]
	forget time.Duration
	now    func() time.Time
	// keyOf is what a client is kept under: its address or /64, or with
	// privacy.addresses: pseudonymize a pseudonym of it (KeepUnder).
	keyOf func(netip.Prefix) string
}

// NewOffenders loads the offenders from file if it exists ("" keeps them
// in memory). forget is how long after its last ban ends a client starts
// over.
func NewOffenders(file string, forget time.Duration) (*Offenders, error) {
	r, err := newRecords(file, maxOffenders, func(key string, o Offence) bool {
		if o.Count <= 0 {
			return false
		}
		if strings.HasPrefix(key, "st-") && len(key) == 15 {
			return true // a pseudonym (privacy.addresses: pseudonymize)
		}
		p, err := netip.ParsePrefix(key)
		return err == nil && p == p.Masked()
	}, nil)
	if err != nil {
		return nil, err
	}
	return &Offenders{r: r, forget: forget, now: time.Now, keyOf: netip.Prefix.String}, nil
}

// KeepUnder keeps the clients under keyOf(their address or /64) from now
// on: a pseudonym that stays the same across days, with privacy.addresses:
// pseudonymize. Call it before the first use.
func (o *Offenders) KeepUnder(keyOf func(netip.Prefix) string) { o.keyOf = keyOf }

// OffenderKey is the key a client is remembered by: its address, or for
// IPv6 its /64, the same that is banned.
func OffenderKey(addr netip.Addr) netip.Prefix { return KernelPrefix(addr) }

// Count is how many bans in a row p has had, not yet forgotten.
func (o *Offenders) Count(p netip.Prefix) int {
	if o == nil {
		return 0
	}
	e, ok := o.r.Snapshot()[o.keyOf(p)]
	if !ok || o.now().Sub(e.Until) > o.forget {
		return 0
	}
	return e.Count
}

// Record remembers that p was banned for the count'th time in a row, until
// until. When the table is full, the clients whose time to be forgotten
// has come make room.
func (o *Offenders) Record(p netip.Prefix, count int, until time.Time) error {
	entry := map[string]Offence{o.keyOf(p): {Count: count, Until: until.UTC()}}
	err := o.r.Put(entry, false)
	if err == nil || len(o.r.Snapshot()) < maxOffenders {
		return err
	}
	if err := o.prune(); err != nil {
		return err
	}
	return o.r.Put(entry, false)
}

// prune drops the clients whose time to be forgotten has come.
func (o *Offenders) prune() error {
	now := o.now()
	return o.r.change(func(m map[string]Offence) ([]string, []string, error) {
		var del []string
		for k, e := range m {
			if now.Sub(e.Until) > o.forget {
				del = append(del, k)
				delete(m, k)
			}
		}
		return nil, del, nil
	}, nil)
}

// Forget lets p start over, as when an operator lifts its ban or forgives
// it. It reports whether p was remembered.
func (o *Offenders) Forget(p netip.Prefix) (bool, error) {
	if o == nil {
		return false, nil
	}
	return o.r.Delete(o.keyOf(p))
}

// Len is how many clients are remembered.
func (o *Offenders) Len() int {
	if o == nil {
		return 0
	}
	return len(o.r.Snapshot())
}

// Pend, Share and Refresh are those of the shared tables (Records).
func (o *Offenders) Pend()                { o.r.Pend() }
func (o *Offenders) Share(st Store) error { return o.r.Share(st) }
func (o *Offenders) Refresh() error       { return o.r.Refresh() }
