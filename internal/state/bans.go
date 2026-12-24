package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/flock"
	"github.com/0x3e4/tempeh/internal/stats"
)

// Ban blocks a client identity outright, before any rule runs.
type Ban struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"` // ip | cidr | ja4 | swarm
	Value   string    `json:"value"`
	Reason  string    `json:"reason,omitempty"`
	Country string    `json:"country,omitempty"` // where the address was when it was banned (ISO 3166); "": not known
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires,omitzero"` // zero: never
	Hits    uint64    `json:"hits"`             // in the file: hits of every worker

	prefix netip.Prefix
	swarm  string         // swarm id of a swarm ban
	host   string         // the host a swarm ban holds on; "": every host
	hits   *atomic.Uint64 // hits here not yet in the file; pointer so Ban values can be copied
}

func (b *Ban) expired(now time.Time) bool {
	return !b.Expires.IsZero() && now.After(b.Expires)
}

// Bans is a set of bans, optionally persisted to a JSON file so they survive
// restarts. Workers that share the file share the bans: every change is
// made under a lock on top of what the file holds, and Refresh picks up
// the changes of the others.
type Bans struct {
	saveMu sync.Mutex // one change at a time in this process
	tombs  tombs      // what it removed just after its store lost its data
	mu     sync.RWMutex
	byID   map[string]*Ban
	idx    banIndex // of byID; rebuilt under mu whenever byID changes
	file   string
	seen   os.FileInfo // the file as last read or written
	now    func() time.Time
	// store, with Share, holds the bans instead of the file, at version
	// ver as last read.
	store Store
	ver   int64
	// pending: a store is configured but has not answered (Pend); changes
	// are refused until Share. Guarded by saveMu.
	pending bool

	// OnChange, if set, is called after a ban is added or removed, here or
	// by another worker.
	OnChange func()
	gen      atomic.Uint64 // one more with every change: Gen
}

// NewBans loads bans from file (if it exists). An empty file name keeps bans
// in memory only.
func NewBans(file string) (*Bans, error) {
	b := &Bans{byID: map[string]*Ban{}, file: file, now: time.Now}
	if file == "" {
		return b, nil
	}
	list, info, err := readBans(file)
	if err != nil {
		return nil, err
	}
	b.replace(list)
	b.seen = info
	return b, nil
}

// readBans reads the ban file; a missing file is an empty list.
func readBans(file string) ([]*Ban, os.FileInfo, error) {
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	var list []*Ban
	if err := json.NewDecoder(f).Decode(&list); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	for _, ban := range list {
		if err := ban.init(); err != nil {
			return nil, nil, fmt.Errorf("%s: ban %s: %w", file, ban.ID, err)
		}
	}
	return list, info, nil
}

// replace makes list the current bans, keeping the hits counted here for
// bans that stay. Caller holds mu or has the only reference. It reports
// whether the set of bans changed.
func (b *Bans) replace(list []*Ban) bool {
	m := make(map[string]*Ban, len(list))
	changed := len(list) != len(b.byID)
	for _, ban := range list {
		if old, ok := b.byID[ban.ID]; ok {
			ban.hits = old.hits
		} else {
			changed = true
		}
		m[ban.ID] = ban
	}
	b.byID = m
	b.idx = indexBans(m)
	return changed
}

// apply runs fn on the bans and indexes them again if it changed them.
// Caller holds mu.
func (b *Bans) apply(fn func(m map[string]*Ban) bool) bool {
	if !fn(b.byID) {
		return false
	}
	b.idx = indexBans(b.byID)
	return true
}

// sameFile reports whether the file is still the version described by
// seen (atomic writes replace it, so a change is a different file).
func sameFile(seen, now os.FileInfo) bool {
	if seen == nil || now == nil {
		return seen == now
	}
	return os.SameFile(seen, now) && seen.Size() == now.Size() && seen.ModTime().Equal(now.ModTime())
}

// Refresh reloads the file if another worker changed it.
func (b *Bans) Refresh() error {
	if b.store != nil {
		return b.refreshShared(false)
	}
	if b.file == "" {
		return nil
	}
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	info, err := os.Stat(b.file)
	if errors.Is(err, os.ErrNotExist) {
		info, err = nil, nil
	}
	if err != nil || sameFile(b.seen, info) {
		return err
	}
	list, info, err := readBans(b.file)
	if err != nil {
		return err
	}
	b.mu.Lock()
	changed := b.replace(list)
	b.mu.Unlock()
	b.seen = info
	if changed {
		b.changed()
	}
	return nil
}

// update changes the bans with fn, which reports whether the set changed.
// With a file, fn sees the bans as the file holds them (other workers'
// changes included) and the result is written back under the file's lock,
// together with the hits counted here.
func (b *Bans) update(fn func(m map[string]*Ban) bool) error {
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	if b.pending {
		return ErrNotShared
	}
	if b.store != nil {
		return b.updateShared(fn)
	}
	if b.file == "" {
		b.mu.Lock()
		changed := b.apply(fn)
		b.mu.Unlock()
		if changed {
			b.changed()
		}
		return nil
	}
	unlock, err := flock.Lock(b.file + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	list, _, err := readBans(b.file)
	if err != nil {
		return err
	}
	b.mu.Lock()
	changed := b.replace(list)
	if b.apply(fn) {
		changed = true
	}
	out := make([]*Ban, 0, len(b.byID))
	for _, ban := range b.byID {
		ban.Hits += ban.hits.Swap(0)
		out = append(out, &Ban{ID: ban.ID, Kind: ban.Kind, Value: ban.Value, Reason: ban.Reason, Country: ban.Country,
			Created: ban.Created, Expires: ban.Expires, Hits: ban.Hits})
	}
	b.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	data, err := json.MarshalIndent(out, "", "  ")
	if err == nil {
		err = WriteFileAtomic(b.file, data, 0o640)
	}
	if info, serr := os.Stat(b.file); serr == nil {
		b.seen = info
	}
	if changed {
		b.changed()
	}
	return err
}

// FlushHits writes the hits counted here to the file, so the other
// workers (and a restart) see them.
func (b *Bans) FlushHits() error {
	if b.store != nil {
		return b.flushShared()
	}
	if b.file == "" {
		return nil
	}
	b.mu.RLock()
	pending := false
	for _, ban := range b.byID {
		if ban.hits.Load() > 0 {
			pending = true
			break
		}
	}
	b.mu.RUnlock()
	if !pending {
		return nil
	}
	return b.update(func(map[string]*Ban) bool { return false })
}

// Who made a ban is told by how its reason starts (Ban.Source); the admin
// API lets nobody else's start so. See OffenderReason too.
const (
	// MCPReason starts the reason of what an MCP client did.
	MCPReason = "MCP: "
	// CanaryReason starts the reason of a ban for following the notice
	// written to AI agents on an answer tempeh refused (agent_canary).
	CanaryReason = "agent canary: "
)

// The sources of bans, as Ban.Source names them.
const (
	FromPerson   = "manual"   // someone's, on the dashboard, with ctl or the admin API; an MCP client's proposal they confirmed too
	FromMCP      = "mcp"      // an MCP client's own
	FromOffender = "offender" // tempeh's, for a client's reputation (state.offender_bans)
	FromCanary   = "canary"   // tempeh's, for following the agent canary
)

// BanSources are the sources of bans, those a person decided on first.
var BanSources = []string{FromPerson, FromMCP, FromOffender, FromCanary}

// Source is who made the ban: one of BanSources.
func (ban *Ban) Source() string {
	switch {
	case strings.HasPrefix(ban.Reason, MCPReason):
		return FromMCP
	case strings.HasPrefix(ban.Reason, OffenderReason):
		return FromOffender
	case strings.HasPrefix(ban.Reason, CanaryReason):
		return FromCanary
	}
	return FromPerson
}

// Prefix returns the address range of an ip or cidr ban.
func (ban *Ban) Prefix() (netip.Prefix, bool) {
	switch ban.Kind {
	case "ip":
		a, err := netip.ParseAddr(ban.Value)
		if err != nil {
			return netip.Prefix{}, false
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	case "cidr":
		p, err := cidrOf(ban.Value)
		return p, err == nil
	}
	return netip.Prefix{}, false
}

// cidrOf is the network a cidr ban names. One written IPv4-mapped
// (::ffff:198.51.100.0/120) is its IPv4 network, as an ip ban's address
// is: clients are looked up by their IPv4 address.
func cidrOf(v string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, errors.New("an IPv4-mapped network needs /96 or longer")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

func (ban *Ban) init() error {
	if ban.hits == nil {
		ban.hits = new(atomic.Uint64)
	}
	switch ban.Kind {
	case "ip":
		a, err := netip.ParseAddr(ban.Value)
		if err != nil {
			return err
		}
		ban.prefix = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
	case "cidr":
		p, err := cidrOf(ban.Value)
		if err != nil {
			return err
		}
		ban.prefix = p
	case "ja4":
		if ban.Value == "" {
			return errors.New("empty ja4")
		}
	case "swarm":
		id, host, scoped := strings.Cut(ban.Value, "@")
		id = strings.ToLower(id)
		if !swarmID.MatchString(id) {
			return errors.New("a swarm ban is a swarm id (12 hex digits), optionally with @host")
		}
		if scoped {
			if host = stats.Host(host); host == "" {
				return errors.New("invalid host in swarm ban")
			}
			ban.Value = id + "@" + host
		} else {
			ban.Value = id
		}
		ban.swarm, ban.host = id, host
	default:
		return fmt.Errorf("unknown ban kind %q (want ip, cidr, ja4 or swarm)", ban.Kind)
	}
	return nil
}

var swarmID = regexp.MustCompile(`^[0-9a-f]{12}$`)

// MaxBans bounds the bans in effect, whoever makes them: every change
// rewrites the file (or reads the store) whole.
const MaxBans = 50000

// ErrTooManyBans refuses a ban beyond MaxBans.
var ErrTooManyBans = fmt.Errorf("too many bans (%d): lift some, or ban a range in place of its addresses", MaxBans)

// Add creates a ban. ttl 0 means permanent.
func (b *Bans) Add(kind, value, reason string, ttl time.Duration) (*Ban, error) {
	return b.AddFrom(kind, value, reason, "", ttl)
}

// AddFrom is Add with the country the address was in: from the request that
// earned the ban, or the GeoIP database. "" is not known.
func (b *Bans) AddFrom(kind, value, reason, country string, ttl time.Duration) (*Ban, error) {
	id := make([]byte, 6)
	_, _ = rand.Read(id)
	now := b.now()
	ban := &Ban{ID: hex.EncodeToString(id), Kind: kind, Value: value, Reason: reason, Country: country, Created: now.UTC()}
	if ttl > 0 {
		ban.Expires = ban.Created.Add(ttl)
	}
	if err := ban.init(); err != nil {
		return nil, err
	}
	// Here, not in init: one made before stays, and can be lifted.
	if kind == "ja4" && strings.ContainsAny(value, ".:/@ \t\r\n") {
		return nil, errors.New("a ja4 ban is a TLS fingerprint, as t13d1516h2_8daaf6152771_02713d6af862; this looks like an address or a name")
	}
	full := false
	err := b.update(func(m map[string]*Ban) bool {
		pruned := false
		if len(m) >= MaxBans {
			pruned = pruneExpired(m, now)
		}
		if full = len(m) >= MaxBans; full {
			return pruned
		}
		m[ban.ID] = ban
		return true
	})
	if err == nil && full {
		err = ErrTooManyBans
	}
	if err != nil {
		return nil, err
	}
	return ban, nil
}

// Remove deletes a ban by id.
func (b *Bans) Remove(id string) (bool, error) {
	found := false
	err := b.update(func(m map[string]*Ban) bool {
		_, found = m[id]
		delete(m, id)
		return found
	})
	return found, err
}

func (b *Bans) changed() {
	b.gen.Add(1)
	if b.OnChange != nil {
		b.OnChange()
	}
}

// Identity is what a ban can name about a request.
type Identity struct {
	Addr  netip.Addr
	JA4   string
	Swarm string // swarm id; "" with swarms off
	Host  string // as stats.Host
}

// Match returns the first active ban covering the request, if any, and
// counts the hit.
func (b *Bans) Match(who Identity) *Ban {
	ban := b.Find(who)
	if ban != nil {
		ban.hits.Add(1)
	}
	return ban
}

// Find is Match without counting the hit. An address ban answers before a
// ja4 or swarm ban, the narrowest address ban first. It looks the request
// up in an index: its cost does not grow with the number of bans.
func (b *Bans) Find(who Identity) *Ban {
	now := b.now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.idx.find(who, func(ban *Ban) bool { return !ban.expired(now) })
}

// CountActive is how many bans in effect have a reason starting with
// prefix ("" counts them all).
func (b *Bans) CountActive(prefix string) int {
	now := b.now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	n := 0
	for _, ban := range b.byID {
		if !ban.expired(now) && strings.HasPrefix(ban.Reason, prefix) {
			n++
		}
	}
	return n
}

// Prune drops the bans that have expired, here and in the file or store,
// so they cost nothing more. The workers call it every half minute.
func (b *Bans) Prune() error {
	b.saveMu.Lock()
	pending := b.pending
	b.saveMu.Unlock()
	if pending {
		return nil // expired bans match nothing; they go once the store answers
	}
	now := b.now()
	expired := false
	b.mu.RLock()
	for _, ban := range b.byID {
		if expired = ban.expired(now); expired {
			break
		}
	}
	b.mu.RUnlock()
	if !expired {
		return nil
	}
	return b.update(func(m map[string]*Ban) bool { return pruneExpired(m, now) })
}

// pruneExpired deletes the expired bans from m and reports whether there
// were any.
func pruneExpired(m map[string]*Ban, now time.Time) bool {
	pruned := false
	for id, ban := range m {
		if ban.expired(now) {
			delete(m, id)
			pruned = true
		}
	}
	return pruned
}

// List returns active bans, newest first, and drops expired ones.
func (b *Bans) List() []Ban {
	if b.store != nil {
		_ = b.refreshShared(true) // the other workers' hits
	}
	now := b.now()
	out, expired := b.active(now)
	if expired {
		_ = b.update(func(m map[string]*Ban) bool { return pruneExpired(m, now) })
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// Active returns the bans in effect as this worker knows them, in no
// order: without asking the store, and so with its hits as last read. For
// what looks at them often (edge_push).
func (b *Bans) Active() []Ban {
	out, _ := b.active(b.now())
	return out
}

// active copies the bans in effect at now, and says whether any have
// expired.
func (b *Bans) active(now time.Time) (out []Ban, expired bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ban := range b.byID {
		if ban.expired(now) {
			expired = true
			continue
		}
		out = append(out, Ban{ID: ban.ID, Kind: ban.Kind, Value: ban.Value, Reason: ban.Reason, Country: ban.Country,
			Created: ban.Created, Expires: ban.Expires, Hits: ban.Hits + ban.hits.Load()})
	}
	return out, expired
}

// WriteFileAtomic writes data to a temporary file next to path and renames
// it into place, so readers never see a half-written file.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Gen grows with every ban added or removed, here or by another worker:
// the dashboard's live stream watches it. A nil Bans has none.
func (b *Bans) Gen() uint64 {
	if b == nil {
		return 0
	}
	return b.gen.Load()
}
