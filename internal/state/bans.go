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
	mu     sync.RWMutex
	byID   map[string]*Ban
	file   string
	seen   os.FileInfo // the file as last read or written
	now    func() time.Time
	// store, with Share, holds the bans instead of the file, at version
	// ver as last read.
	store Store
	ver   int64

	// OnChange, if set, is called after a ban is added or removed, here or
	// by another worker.
	OnChange func()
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
	return changed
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
	if b.store != nil {
		return b.updateShared(fn)
	}
	if b.file == "" {
		b.mu.Lock()
		changed := fn(b.byID)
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
	if fn(b.byID) {
		changed = true
	}
	out := make([]*Ban, 0, len(b.byID))
	for _, ban := range b.byID {
		ban.Hits += ban.hits.Swap(0)
		out = append(out, &Ban{ID: ban.ID, Kind: ban.Kind, Value: ban.Value, Reason: ban.Reason,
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
		p, err := netip.ParsePrefix(ban.Value)
		return p.Masked(), err == nil
	}
	return netip.Prefix{}, false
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
		p, err := netip.ParsePrefix(ban.Value)
		if err != nil {
			return err
		}
		ban.prefix = p.Masked()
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

// Add creates a ban. ttl 0 means permanent.
func (b *Bans) Add(kind, value, reason string, ttl time.Duration) (*Ban, error) {
	id := make([]byte, 6)
	_, _ = rand.Read(id)
	ban := &Ban{ID: hex.EncodeToString(id), Kind: kind, Value: value, Reason: reason, Created: b.now().UTC()}
	if ttl > 0 {
		ban.Expires = ban.Created.Add(ttl)
	}
	if err := ban.init(); err != nil {
		return nil, err
	}
	err := b.update(func(m map[string]*Ban) bool {
		m[ban.ID] = ban
		return true
	})
	return ban, err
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

// Find is Match without counting the hit.
func (b *Bans) Find(who Identity) *Ban {
	now := b.now()
	addr := who.Addr.Unmap()
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ban := range b.byID {
		if ban.expired(now) {
			continue
		}
		hit := false
		switch ban.Kind {
		case "ip", "cidr":
			hit = addr.IsValid() && ban.prefix.Contains(addr)
		case "ja4":
			hit = who.JA4 != "" && ban.Value == who.JA4
		case "swarm":
			hit = who.Swarm != "" && ban.swarm == who.Swarm && (ban.host == "" || ban.host == who.Host)
		}
		if hit {
			return ban
		}
	}
	return nil
}

// List returns active bans, newest first, and drops expired ones.
func (b *Bans) List() []Ban {
	if b.store != nil {
		_ = b.refreshShared(true) // the other workers' hits
	}
	now := b.now()
	b.mu.RLock()
	var out []Ban
	expired := false
	for _, ban := range b.byID {
		if ban.expired(now) {
			expired = true
			continue
		}
		out = append(out, Ban{ID: ban.ID, Kind: ban.Kind, Value: ban.Value, Reason: ban.Reason,
			Created: ban.Created, Expires: ban.Expires, Hits: ban.Hits + ban.hits.Load()})
	}
	b.mu.RUnlock()
	if expired {
		_ = b.update(func(m map[string]*Ban) bool {
			pruned := false
			for id, ban := range m {
				if ban.expired(now) {
					delete(m, id)
					pruned = true
				}
			}
			return pruned
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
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
