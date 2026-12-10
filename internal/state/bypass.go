package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/flock"
)

// AllHosts is the Host of a bypass for every host.
const AllHosts = "*"

// ModeAttack is the opposite of a bypass, for the same places and the same
// while: everyone has to pass a challenge.
const ModeAttack = "attack"

// ModeWait opens the waiting room for the same places and the same while:
// visitors over its capacity wait their turn (internal/room).
const ModeWait = "wait"

// Bypass suspends enforcement on a host, or on all of them, for a while. It
// always ends: there is no bypass without an Until.
type Bypass struct {
	Host    string    `json:"host"`           // a host name, *.domain or AllHosts
	Mode    string    `json:"mode,omitempty"` // "" (no enforcing), ModeAttack or ModeWait
	Until   time.Time `json:"until"`
	Reason  string    `json:"reason,omitempty"`
	By      string    `json:"by,omitempty"`
	Created time.Time `json:"created"`
}

// Bypasses holds the bypasses in effect. They are read on every request, so
// Active takes no lock. Like Bans and RuleModes they survive a restart, and
// workers share them through the file or the store.
type Bypasses struct {
	mu     sync.Mutex
	tombs  tombs // what it removed just after its store lost its data
	m      map[string]Bypass
	raw    map[string]string // with a store: each entry as it holds it
	active atomic.Pointer[map[string]Bypass]
	file   string
	seen   os.FileInfo
	store  Store
	wait   bool // a store is configured and not attached yet
	ver    int64
	now    func() time.Time
	gen    atomic.Uint64 // one more with every change: Gen
}

// Pend marks the bypasses as waiting for their store; see Records.Pend.
func (b *Bypasses) Pend() {
	b.mu.Lock()
	b.wait = b.store == nil
	b.mu.Unlock()
}

// NewBypasses loads the bypasses from file if it exists. An empty file name
// keeps them in memory.
func NewBypasses(file string) (*Bypasses, error) {
	b := &Bypasses{file: file, now: time.Now, m: map[string]Bypass{}}
	if file != "" {
		m, info, err := readBypasses(file)
		if err != nil {
			return nil, err
		}
		b.m, b.seen = m, info
	}
	b.publish()
	return b, nil
}

func readBypasses(file string) (map[string]Bypass, os.FileInfo, error) {
	m := map[string]Bypass{}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	info, err := os.Stat(file)
	return m, info, err
}

func (b *Bypasses) publish() {
	m := maps.Clone(b.m)
	b.active.Store(&m)
	b.gen.Add(1)
}

// Gen grows with every change, here or from another worker: the
// dashboard's live stream watches it. A nil Bypasses has none.
func (b *Bypasses) Gen() uint64 {
	if b == nil {
		return 0
	}
	return b.gen.Load()
}

// Active returns what is in effect for host (normalized, as stats.Host
// makes it): its own, the closest *.domain's, or the one for all hosts. The
// closest wins, so one host can be under attack during a bypass for all.
func (b *Bypasses) Active(host string) (Bypass, bool) {
	return b.activeSkipping(host, "-") // no mode is "-": "" is a bypass's
}

// ActiveSkipping is Active with the entries of mode left out: what is in
// effect for host while that mode does nothing (a waiting room left open
// with features.waiting_room off).
func (b *Bypasses) ActiveSkipping(host, mode string) (Bypass, bool) {
	return b.activeSkipping(host, mode)
}

func (b *Bypasses) activeSkipping(host, skip string) (Bypass, bool) {
	if b == nil {
		return Bypass{}, false
	}
	m := *b.active.Load()
	if len(m) == 0 {
		return Bypass{}, false
	}
	now := b.now()
	running := func(key string) (Bypass, bool) {
		e, ok := m[key]
		return e, ok && e.Mode != skip && now.Before(e.Until)
	}
	if e, ok := running(host); ok && host != "" {
		return e, true
	}
	for d := host; ; {
		_, rest, ok := strings.Cut(d, ".")
		if !ok {
			return running(AllHosts)
		}
		if e, ok := running("*." + rest); ok {
			return e, true
		}
		d = rest
	}
}

// List returns the bypasses still in effect.
func (b *Bypasses) List() []Bypass {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Bypass{}
	now := b.now()
	for _, e := range b.m {
		if now.Before(e.Until) {
			out = append(out, e)
		}
	}
	return out
}

// Set starts a bypass, or replaces the one for the same host.
func (b *Bypasses) Set(e Bypass) error {
	return b.change(e.Host, &e, nil)
}

// SetChecked sets e if check, shown the entries in effect as they are
// under the lock (the file read again, or the store), allows it: a check
// made on this worker's copy alone could miss what another worker set
// moments ago. With a store, read and write are not one step across
// hosts; the window is that of the round trip.
func (b *Bypasses) SetChecked(e Bypass, check func(entries map[string]Bypass) error) error {
	return b.change(e.Host, &e, check)
}

// Remove ends the bypass for host. It reports whether there was one.
func (b *Bypasses) Remove(host string) (bool, error) {
	b.mu.Lock()
	e, ok := b.m[host]
	b.mu.Unlock()
	if !ok || !b.now().Before(e.Until) {
		return false, b.change(host, nil, nil)
	}
	return true, b.change(host, nil, nil)
}

// RemoveChecked ends the bypass for host if check, shown the entries in
// effect as they are under the lock, allows it, as SetChecked sets one. It
// reports whether there was one in effect then.
func (b *Bypasses) RemoveChecked(host string, check func(entries map[string]Bypass) error) (bool, error) {
	found := false
	err := b.change(host, nil, func(entries map[string]Bypass) error {
		_, found = entries[host]
		return check(entries)
	})
	return found, err
}

// live is m without what ended by now.
func (b *Bypasses) live(m map[string]Bypass) map[string]Bypass {
	now := b.now()
	out := make(map[string]Bypass, len(m))
	for k, v := range m {
		if now.Before(v.Until) {
			out[k] = v
		}
	}
	return out
}

func (b *Bypasses) change(host string, e *Bypass, check func(map[string]Bypass) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wait {
		return ErrNotShared
	}
	if b.store != nil {
		// The store lost its data since this worker last read it: give it
		// the bypasses first, as a refresh would, or this change would be
		// all it holds.
		ver, err := b.store.Version()
		if err != nil {
			return err
		}
		if storeLost(b.ver, ver, false) || check != nil {
			if err := b.reloadShared(true); err != nil {
				return err
			}
		}
		if check != nil {
			if err := check(b.live(b.m)); err != nil {
				return err
			}
		}
		if e == nil && check != nil {
			return b.removeChecked(host, check)
		}
		if e == nil {
			if old, ok := b.m[host]; ok {
				if data, jerr := json.Marshal(old); jerr == nil {
					b.tombs.removed(host, string(data))
				}
			}
			err = b.store.Delete(host)
		} else {
			data, jerr := json.Marshal(e)
			if jerr != nil {
				return jerr
			}
			b.tombs.forget(host)
			err = b.store.Put(host, string(data))
		}
		if err != nil {
			return err
		}
		return b.reloadShared(true)
	}
	apply := func(m map[string]Bypass) {
		if e == nil {
			delete(m, host)
		} else {
			m[host] = *e
		}
		now := b.now()
		for k, v := range m {
			if !now.Before(v.Until) {
				delete(m, k)
			}
		}
	}
	if b.file == "" {
		if check != nil {
			if err := check(b.live(b.m)); err != nil {
				return err
			}
		}
		apply(b.m)
		b.publish()
		return nil
	}
	unlock, err := flock.Lock(b.file + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	m, _, err := readBypasses(b.file) // with the other workers' changes
	if err != nil {
		return err
	}
	if check != nil {
		if err := check(b.live(m)); err != nil {
			return err
		}
	}
	apply(m)
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(b.file, data, 0o640); err != nil {
		return err
	}
	b.m = m
	if info, err := os.Stat(b.file); err == nil {
		b.seen = info
	}
	b.publish()
	return nil
}

// Refresh picks up what other workers changed.
func (b *Bypasses) Refresh() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.store != nil {
		return b.reloadShared(false)
	}
	if b.file == "" {
		return nil
	}
	info, err := os.Stat(b.file)
	if errors.Is(err, os.ErrNotExist) {
		info, err = nil, nil
	}
	if err != nil || sameFile(b.seen, info) {
		return err
	}
	m, info, err := readBypasses(b.file)
	if err != nil {
		return err
	}
	b.m, b.seen = m, info
	b.publish()
	return nil
}

// Share moves the bypasses to st, for workers on different hosts.
func (b *Bypasses) Share(st Store) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	ver, err := st.Version()
	if err != nil {
		return err
	}
	if ver == 0 && len(b.m) > 0 {
		var pairs []string
		for host, e := range b.m {
			data, err := json.Marshal(e)
			if err != nil {
				return err
			}
			pairs = append(pairs, host, string(data))
		}
		if err := st.Put(pairs...); err != nil {
			return err
		}
	}
	b.store, b.wait = st, false
	return b.reloadShared(true)
}

// removeChecked removes host's entry from the store only as check saw it:
// one another worker wrote since is judged again, not removed unseen.
// The bypasses are read anew and check passed; caller holds mu.
func (b *Bypasses) removeChecked(host string, check func(map[string]Bypass) error) error {
	for try := 0; ; try++ {
		raw, ok := b.raw[host]
		if !ok {
			return nil
		}
		if old, ok := b.m[host]; ok {
			if data, err := json.Marshal(old); err == nil {
				b.tombs.removed(host, string(data))
			}
		}
		if err := b.store.DeleteIf(host, raw); err != nil {
			return err
		}
		if err := b.reloadShared(true); err != nil {
			return err
		}
		if _, still := b.raw[host]; !still {
			return nil
		}
		if try == 2 {
			return fmt.Errorf("bypasses: %s changed while it was being removed", host)
		}
		if err := check(b.live(b.m)); err != nil {
			return err
		}
	}
}

func (b *Bypasses) reloadShared(always bool) error {
	if !always {
		ver, err := b.store.Version()
		if err != nil || ver == b.ver {
			return err
		}
	}
	fields, ver, err := b.store.Load()
	if err != nil {
		return err
	}
	if storeLost(b.ver, ver, false) {
		b.tombs.lost()
	}
	if storeLost(b.ver, ver, false) && len(b.m) > 0 {
		// The store lost its data: give it ours, which has every removal,
		// or what it lacks of ours if another worker wrote first.
		mine := map[string]string{}
		for host, e := range b.m {
			data, err := json.Marshal(e)
			if err != nil {
				return err
			}
			mine[host] = string(data)
		}
		if err := b.store.Put(lostPairs(fields, mine)...); err != nil {
			return err
		}
		if fields, ver, err = b.store.Load(); err != nil {
			return err
		}
	}
	if pairs := b.tombs.sweep(fields); len(pairs) > 0 {
		_ = b.store.DeleteIf(pairs...) // removed here, given back by a worker that found the loss later
	}
	m := map[string]Bypass{}
	for host, v := range fields {
		var e Bypass
		if json.Unmarshal([]byte(v), &e) == nil {
			m[host] = e
		}
	}
	b.m, b.raw, b.ver = m, fields, ver
	b.keepFile()
	b.publish()
	return nil
}

// keepFile writes the bypasses as the store has them to the file; see
// Records.keepFile.
func (b *Bypasses) keepFile() {
	if b.file == "" {
		return
	}
	unlock, err := flock.Lock(b.file + ".lock")
	if err != nil {
		return
	}
	defer unlock()
	if data, err := json.MarshalIndent(b.m, "", "  "); err == nil && WriteFileAtomic(b.file, data, 0o640) == nil {
		if info, err := os.Stat(b.file); err == nil {
			b.seen = info
		}
	}
}
