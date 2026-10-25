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
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Ban blocks a client identity outright, before any rule runs.
type Ban struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"` // ip | cidr | ja4
	Value   string    `json:"value"`
	Reason  string    `json:"reason,omitempty"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires,omitzero"` // zero: never
	Hits    uint64    `json:"hits"`

	prefix netip.Prefix
	hits   *atomic.Uint64 // pointer so Ban values can be copied
}

func (b *Ban) expired(now time.Time) bool {
	return !b.Expires.IsZero() && now.After(b.Expires)
}

// Bans is a set of bans, optionally persisted to a JSON file so they survive
// restarts.
type Bans struct {
	saveMu sync.Mutex // orders snapshot+rename so an older snapshot never wins
	mu     sync.RWMutex
	byID   map[string]*Ban
	file   string
	now    func() time.Time

	// OnChange, if set, is called after a ban is added or removed.
	OnChange func()
}

// NewBans loads bans from file (if it exists). An empty file name keeps bans
// in memory only.
func NewBans(file string) (*Bans, error) {
	b := &Bans{byID: map[string]*Ban{}, file: file, now: time.Now}
	if file == "" {
		return b, nil
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Ban
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for _, ban := range list {
		if err := ban.init(); err != nil {
			return nil, err
		}
		ban.hits.Store(ban.Hits)
		b.byID[ban.ID] = ban
	}
	return b, nil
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
	default:
		return fmt.Errorf("unknown ban kind %q (want ip, cidr or ja4)", ban.Kind)
	}
	return nil
}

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
	b.mu.Lock()
	b.byID[ban.ID] = ban
	b.mu.Unlock()
	err := b.save()
	b.changed()
	return ban, err
}

// Remove deletes a ban by id.
func (b *Bans) Remove(id string) (bool, error) {
	b.mu.Lock()
	_, ok := b.byID[id]
	delete(b.byID, id)
	b.mu.Unlock()
	if !ok {
		return false, nil
	}
	err := b.save()
	b.changed()
	return true, err
}

func (b *Bans) changed() {
	if b.OnChange != nil {
		b.OnChange()
	}
}

// Match returns the first active ban covering the client, if any.
func (b *Bans) Match(addr netip.Addr, ja4 string) *Ban {
	now := b.now()
	addr = addr.Unmap()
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
			hit = ja4 != "" && ban.Value == ja4
		}
		if hit {
			ban.hits.Add(1)
			return ban
		}
	}
	return nil
}

// List returns active bans, newest first, and drops expired ones.
func (b *Bans) List() []Ban {
	now := b.now()
	b.mu.Lock()
	var out []Ban
	pruned := false
	for id, ban := range b.byID {
		if ban.expired(now) {
			delete(b.byID, id)
			pruned = true
			continue
		}
		c := Ban{ID: ban.ID, Kind: ban.Kind, Value: ban.Value, Reason: ban.Reason,
			Created: ban.Created, Expires: ban.Expires, Hits: ban.hits.Load()}
		out = append(out, c)
	}
	b.mu.Unlock()
	if pruned {
		_ = b.save()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// save writes bans atomically (temp file + rename).
func (b *Bans) save() error {
	if b.file == "" {
		return nil
	}
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	b.mu.RLock()
	list := make([]*Ban, 0, len(b.byID))
	for _, ban := range b.byID {
		list = append(list, &Ban{ID: ban.ID, Kind: ban.Kind, Value: ban.Value, Reason: ban.Reason,
			Created: ban.Created, Expires: ban.Expires, Hits: ban.hits.Load()})
	}
	b.mu.RUnlock()
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(b.file, data, 0o640)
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
