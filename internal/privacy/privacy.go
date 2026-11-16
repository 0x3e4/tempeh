// Package privacy turns client addresses into pseudonyms (privacy.addresses:
// pseudonymize): what tempeh keeps, ships and shows names a client by a
// keyed hash of its address, ip-k3j9x2m4qa7b, never the address.
//
// The key changes every day (UTC), and each day's key is a hash of the day
// before's, which is then thrown away: from today's key yesterday's cannot
// be computed, so once a day is over its pseudonyms point to no address,
// not even for whoever holds the key file. Within a day a client keeps its
// pseudonym, on every worker (they share the key), so a day's decisions
// still add up per client. Whoever holds today's key can try every IPv4
// address against today's pseudonyms: the mode protects what was kept and
// shipped afterwards, not the running day from the operator.
//
// A second key, Stable, never changes: for what has to recognise a client
// across days (how many bans in a row it had), and is kept as a pseudonym
// too. Whoever holds the key file can test addresses against those, so
// what is kept under it is kept no longer than it is needed (the repeat
// offenders, until forget has passed).
package privacy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Store keeps the key state: a file next to the bans, the cluster's Redis
// with several hosts, or nothing (a new key on every start).
type Store interface {
	Load() (string, error) // "" when there is none yet
	Save(state string) error
}

// state is what the store holds.
type state struct {
	Day    string `json:"day"`    // 2006-01-02, UTC
	Key    string `json:"key"`    // that day's key, hex
	Stable string `json:"stable"` // the key that never changes, hex
}

// Pseudonyms turns addresses into pseudonyms and remembers, in memory only
// and for today and yesterday, which address a pseudonym stands for, so an
// operator can still act on a client the dashboard shows by its pseudonym.
type Pseudonyms struct {
	store Store
	now   func() time.Time

	mu      sync.Mutex
	day     string
	key     []byte
	stable  []byte
	shared  bool                  // the key came from the store, or went into it
	known   map[string]netip.Addr // today's pseudonyms, the latest ones
	older   map[string]netip.Addr // today's, before known filled up
	before  map[string]netip.Addr // yesterday's
	maxKeep int
}

// maxKnown bounds the pseudonyms remembered at a time: when known holds as
// many, it becomes older and the one older held is forgotten, so a client
// seen lately always resolves, however many came before it.
const maxKnown = 200_000

// New loads the key state from store (nil: in memory, a new key every
// start) and moves it on to today. When the store does not answer (Redis
// down at the start), it still returns pseudonyms, with a key of its own
// until Sync gets the store's, and the error.
func New(store Store) (*Pseudonyms, error) {
	return (&Pseudonyms{store: store, now: time.Now}).init()
}

func (p *Pseudonyms) init() (*Pseudonyms, error) {
	p.known, p.older, p.before, p.maxKeep = map[string]netip.Addr{}, map[string]netip.Addr{}, map[string]netip.Addr{}, maxKnown
	var st state
	if p.store != nil {
		raw, err := p.store.Load()
		switch {
		case err != nil:
			p.key, p.stable, p.day = random(), random(), p.today()
			return p, err
		case raw != "" && json.Unmarshal([]byte(raw), &st) != nil:
			return nil, errors.New("privacy: the key state does not read")
		}
	}
	key, err1 := hex.DecodeString(st.Key)
	stable, err2 := hex.DecodeString(st.Stable)
	if st.Day == "" || err1 != nil || err2 != nil || len(key) != 32 || len(stable) != 32 {
		key, stable = random(), random()
		st.Day = p.today()
	} else {
		p.shared = true
	}
	p.day, p.key, p.stable = st.Day, key, stable
	p.mu.Lock()
	defer p.mu.Unlock()
	return p, p.rotate(true)
}

func random() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

func (p *Pseudonyms) today() string { return p.now().UTC().Format(time.DateOnly) }

// rotate moves the key on, one hash a day, to today, forgetting every
// earlier key, and saves the state when it changed (or always). Caller
// holds mu.
func (p *Pseudonyms) rotate(save bool) error {
	today := p.today()
	if p.day >= today && !save {
		return nil
	}
	moved := false
	for p.day < today {
		next, err := time.Parse(time.DateOnly, p.day)
		if err != nil {
			return err
		}
		p.key = mac(p.key, []byte("next day"))
		p.day = next.AddDate(0, 0, 1).Format(time.DateOnly)
		if moved {
			clear(p.before)
		} else {
			p.before = p.known
			maps.Copy(p.before, p.older)
		}
		p.known, p.older = map[string]netip.Addr{}, map[string]netip.Addr{}
		moved = true
	}
	if p.store == nil || !save && !moved {
		return nil
	}
	data, _ := json.Marshal(state{Day: p.day, Key: hex.EncodeToString(p.key), Stable: hex.EncodeToString(p.stable)})
	if err := p.store.Save(string(data)); err != nil {
		return err
	}
	p.shared = true
	return nil
}

// Sync picks up a key another worker moved on, and moves this one on when
// the day changed. A worker that started without the store (Redis had not
// answered) takes the store's key once it has one, or puts its own there.
// Call it now and then (every cluster.sync).
func (p *Pseudonyms) Sync() error {
	if p.store == nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.rotate(false)
	}
	raw, err := p.store.Load()
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var st state
	if raw == "" || json.Unmarshal([]byte(raw), &st) != nil {
		return p.rotate(!p.shared) // nothing there yet: ours
	}
	key, err1 := hex.DecodeString(st.Key)
	stable, err2 := hex.DecodeString(st.Stable)
	if err1 == nil && err2 == nil && len(key) == 32 && len(stable) == 32 && (st.Day > p.day || !p.shared && st.Day >= p.day) {
		if !hmac.Equal(key, p.key) {
			p.before, p.known, p.older = p.known, map[string]netip.Addr{}, map[string]netip.Addr{}
		}
		p.day, p.key, p.stable, p.shared = st.Day, key, stable, true
	}
	return p.rotate(false)
}

func mac(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

var lower32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func encode(sum []byte) string { return strings.ToLower(lower32.EncodeToString(sum[:8]))[:12] }

// Of is the pseudonym of an address or a network (203.0.113.7,
// 2001:db8::/48) for today: ip-…, or net-… for a network. Anything else
// comes back as it is: a pseudonym already, or no address at all. The
// address is remembered, so the pseudonym resolves on this worker
// (Address): for clients, which operators act on.
func (p *Pseudonyms) Of(s string) string { return p.of(s, true) }

// Name is Of without remembering the address: for addresses a client wrote
// itself (X-Forwarded-For from anyone), which would otherwise push the
// clients out of what resolves.
func (p *Pseudonyms) Name(s string) string { return p.of(s, false) }

func (p *Pseudonyms) of(s string, remember bool) string {
	if p == nil || s == "" || IsPseudonym(s) {
		return s
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return p.addr(a.Unmap(), remember)
	}
	if n, err := netip.ParsePrefix(s); err == nil {
		n = n.Masked()
		p.mu.Lock()
		defer p.mu.Unlock()
		_ = p.rotate(false)
		return "net-" + encode(mac(p.key, []byte("net\x00"+n.String())))
	}
	return s
}

func (p *Pseudonyms) addr(a netip.Addr, remember bool) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.rotate(false)
	name := "ip-" + encode(mac(p.key, []byte("ip\x00"+a.String())))
	if _, ok := p.known[name]; remember && !ok {
		if len(p.known) >= p.maxKeep {
			p.older, p.known = p.known, map[string]netip.Addr{}
		}
		p.known[name] = a
	}
	return name
}

// Text replaces every address in a text (a header value with a list, a
// Forwarded header, an address with its port, a log line) with its
// pseudonym, without remembering the addresses: anyone can write thousands
// into one header.
func (p *Pseudonyms) Text(v string) string {
	if p == nil {
		return v
	}
	var b strings.Builder
	addrChar := func(c byte) bool {
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.'
	}
	for i := 0; i < len(v); {
		if !addrChar(v[i]) {
			b.WriteByte(v[i])
			i++
			continue
		}
		j := i
		for j < len(v) && addrChar(v[j]) {
			j++
		}
		run := v[i:j]
		switch {
		case !strings.ContainsAny(run, ".:"):
			b.WriteString(run)
		default:
			if a, err := netip.ParseAddr(run); err == nil {
				b.WriteString(p.Name(a.String()))
			} else if ap, err := netip.ParseAddrPort(run); err == nil {
				b.WriteString(p.Name(ap.Addr().String()))
			} else if k := strings.LastIndexByte(run, ':'); k > 0 {
				// An address followed by a colon and more text ("from
				// 192.0.2.1:443: tls: ..." reads as one run up to there).
				if a, err := netip.ParseAddr(run[:k]); err == nil {
					b.WriteString(p.Name(a.String()) + run[k:])
				} else if ap, err := netip.ParseAddrPort(run[:k]); err == nil {
					b.WriteString(p.Name(ap.Addr().String()) + run[k:])
				} else {
					b.WriteString(run)
				}
			} else {
				b.WriteString(run)
			}
		}
		i = j
	}
	return b.String()
}

// Stable is the pseudonym of an address or network under the key that
// never changes: for what has to know a client again on later days.
func (p *Pseudonyms) Stable(s string) string {
	if p == nil {
		return s
	}
	return "st-" + encode(mac(p.stable, []byte(s)))
}

// Address is the address a pseudonym of today or yesterday stands for, if
// this worker saw it.
func (p *Pseudonyms) Address(name string) (netip.Addr, bool) {
	if p == nil {
		return netip.Addr{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.rotate(false)
	if a, ok := p.known[name]; ok {
		return a, true
	}
	if a, ok := p.older[name]; ok {
		return a, true
	}
	a, ok := p.before[name]
	return a, ok
}

// Day is the day of the key in use.
func (p *Pseudonyms) Day() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.rotate(false)
	return p.day
}

// IsPseudonym reports whether s is a pseudonym of tempeh's.
func IsPseudonym(s string) bool {
	return len(s) == 15 && strings.HasPrefix(s, "ip-") || len(s) == 16 && strings.HasPrefix(s, "net-") || len(s) == 15 && strings.HasPrefix(s, "st-")
}
