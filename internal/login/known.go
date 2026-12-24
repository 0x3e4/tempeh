package login

// Unusual logins: what tempeh learned of each account's good logins, and
// what is new about a login's place. An account that always logs in from
// Austria through two home networks, and now from a data centre abroad, is
// worth a look before and after the password is checked.
//
// tempeh learns from good logins only (a failed one is anyone's), and
// flags nothing until an account had a few: then only what is new on a
// coarse scale, a country, a data centre, Tor. A new network or a new
// device alone is not flagged: mobile networks change, browsers update.
// It is said, for the trace.
//
// Accounts are pseudonyms; what is kept of a login is its country, its
// network's number, whether it came from a data centre or Tor, and a hash
// of its browser family and TLS fingerprint. Never a name, never an
// address. What is not seen again for Forget goes.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/fingerprint"
)

// Reasons a login is unusual (login.unusual).
const (
	NewCountry = "new_country" // a country the account never logged in from
	Datacenter = "datacenter"  // a hosting network, and the account never logged in from one
	Tor        = "tor"         // through Tor, and the account never did
	FastTravel = "fast_travel" // another country than its last good login's, farther than anyone travels in the time between
)

// MaxSpeedKMH is how fast anyone travels at most: an airliner's speed, in
// km/h, measured on the least distance between the two countries.
const MaxSpeedKMH = 1000

// KnownOptions set the learning.
type KnownOptions struct {
	// Learn is how many good logins an account needs before anything of
	// its logins is unusual.
	Learn int `yaml:"learn"`
	// Forget drops what was not seen again for this long: a country, a
	// network, a device, an account.
	Forget time.Duration `yaml:"forget"`
	// MaxAccounts bounds the accounts kept; past it, the one longest
	// without a good login goes.
	MaxAccounts int `yaml:"max_accounts"`
}

// Defaults of the learning.
const (
	DefaultLearn       = 3
	DefaultForget      = 90 * 24 * time.Hour
	DefaultMaxAccounts = 100_000

	maxCountries = 16
	maxNetworks  = 32
	maxDevices   = 16
	// alertEvery bounds the alerts of one account.
	alertEvery = time.Hour
)

// Place is where a login comes from, as tempeh knows it.
type Place struct {
	Country string // ISO 3166-1 alpha-2; "" not known
	ASN     uint32 // 0 not known
	Hosting bool   // a network that rents out servers
	Tor     bool   // an onion visitor, or a Tor exit (T1)
	Device  string // browser family and TLS fingerprint, as DeviceKey makes it
}

// DeviceKey is what Place.Device holds: a hash of the browser family and
// what of the TLS fingerprint stays the same for one browser, "" when
// neither is known.
func DeviceKey(family, ja4 string) string {
	if family == "" && ja4 == "" {
		return ""
	}
	return strconv.FormatUint(hashed(family+"\x00"+fingerprint.Stable(ja4)), 36)
}

// Judgement is what tempeh says of a login's place for its account.
type Judgement struct {
	Unusual    []string // the reasons, empty while learning or when it fits
	Known      int      // the account's good logins learned
	NewNetwork bool     // a network the account never logged in from (said, not flagged)
	NewDevice  bool     // a device the account never logged in with (said, not flagged)
	// From another country than the last good login's: that country, at
	// least how far apart the two are, and the minutes between.
	TravelFrom    string
	TravelKM      int
	TravelMinutes int
}

// profile is an account's good logins.
type profile struct {
	N         int                  `json:"n"`
	Last      time.Time            `json:"last"`
	Countries map[string]time.Time `json:"countries,omitempty"`
	Networks  map[string]time.Time `json:"networks,omitempty"`
	Devices   map[string]time.Time `json:"devices,omitempty"`
	Hosting   time.Time            `json:"hosting,omitzero"` // the last good login from a data centre
	Tor       time.Time            `json:"tor,omitzero"`
	// The last good login with a country (Tor has none), and when.
	LastCountry   string    `json:"last_country,omitempty"`
	LastCountryAt time.Time `json:"last_country_at,omitzero"`
	alerted       time.Time
}

// Known keeps the accounts' good logins.
type Known struct {
	opt      KnownOptions
	distance func(a, b string) (km float64, ok bool)
	mu       sync.Mutex
	accounts map[string]*profile
}

// WithDistance measures how far apart two countries are at least
// (geo.Distance), for fast_travel; without it there is none.
func (k *Known) WithDistance(d func(a, b string) (float64, bool)) *Known {
	k.distance = d
	return k
}

// NewKnown keeps the good logins, with the defaults where opt leaves them.
func NewKnown(opt KnownOptions) *Known {
	if opt.Learn <= 0 {
		opt.Learn = DefaultLearn
	}
	if opt.Forget <= 0 {
		opt.Forget = DefaultForget
	}
	if opt.MaxAccounts <= 0 {
		opt.MaxAccounts = DefaultMaxAccounts
	}
	return &Known{opt: opt, accounts: map[string]*profile{}}
}

// Judge says what is new about a login's place for the account, before
// the upstream checks it.
func (k *Known) Judge(account string, p Place, now time.Time) Judgement {
	if k == nil || account == "" {
		return Judgement{}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	pr := k.accounts[account]
	if pr == nil {
		return Judgement{}
	}
	j := Judgement{Known: pr.N}
	fresh := func(m map[string]time.Time, key string) bool {
		t, ok := m[key]
		return key != "" && (!ok || now.Sub(t) > k.opt.Forget)
	}
	j.NewNetwork = p.ASN != 0 && fresh(pr.Networks, strconv.FormatUint(uint64(p.ASN), 10))
	j.NewDevice = fresh(pr.Devices, p.Device)
	// From another country than the last good login's: how far, how fast.
	fast := false
	if k.distance != nil && !p.Tor && p.Country != "" && pr.LastCountry != "" && p.Country != pr.LastCountry && now.Sub(pr.LastCountryAt) <= k.opt.Forget {
		if km, ok := k.distance(pr.LastCountry, p.Country); ok && km > 0 {
			gap := max(now.Sub(pr.LastCountryAt), time.Minute) // clocks of two workers; and no one is quicker
			j.TravelFrom, j.TravelKM, j.TravelMinutes = pr.LastCountry, int(km), int(gap/time.Minute)
			fast = km/gap.Hours() > MaxSpeedKMH
		}
	}
	if pr.N < k.opt.Learn {
		return j // still learning: nothing is unusual yet
	}
	switch {
	case p.Tor:
		if pr.Tor.IsZero() || now.Sub(pr.Tor) > k.opt.Forget {
			j.Unusual = append(j.Unusual, Tor)
		}
	case fresh(pr.Countries, p.Country):
		j.Unusual = append(j.Unusual, NewCountry)
	}
	if p.Hosting && (pr.Hosting.IsZero() || now.Sub(pr.Hosting) > k.opt.Forget) {
		j.Unusual = append(j.Unusual, Datacenter)
	}
	if fast {
		j.Unusual = append(j.Unusual, FastTravel)
	}
	return j
}

// Learn takes a good login of the account in: its place becomes usual.
// One at or before the last learned (a log read again, another worker's
// that came late) adds its place but is not counted twice.
func (k *Known) Learn(account string, p Place, at time.Time) {
	if k == nil || account == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	pr := k.accounts[account]
	if pr == nil {
		if len(k.accounts) >= k.opt.MaxAccounts {
			k.dropOldest()
		}
		pr = &profile{}
		k.accounts[account] = pr
	}
	if at.After(pr.Last) {
		pr.N++
		pr.Last = at
	}
	if p.Country != "" && !p.Tor {
		see(&pr.Countries, p.Country, at, maxCountries)
		if at.After(pr.LastCountryAt) {
			pr.LastCountry, pr.LastCountryAt = p.Country, at
		}
	}
	if p.ASN != 0 {
		see(&pr.Networks, strconv.FormatUint(uint64(p.ASN), 10), at, maxNetworks)
	}
	if p.Device != "" {
		see(&pr.Devices, p.Device, at, maxDevices)
	}
	if p.Hosting && at.After(pr.Hosting) {
		pr.Hosting = at
	}
	if p.Tor && at.After(pr.Tor) {
		pr.Tor = at
	}
}

// Alert says whether to tell people of an unusual good login of the
// account now: once an hour at most, on this worker.
func (k *Known) Alert(account string, now time.Time) bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	pr := k.accounts[account]
	if pr == nil || now.Sub(pr.alerted) < alertEvery {
		return false
	}
	pr.alerted = now
	return true
}

// see notes key at, keeping at most max keys: the one seen longest ago
// goes.
func see(m *map[string]time.Time, key string, at time.Time, max int) {
	if *m == nil {
		*m = map[string]time.Time{}
	}
	if t, ok := (*m)[key]; ok {
		if at.After(t) {
			(*m)[key] = at
		}
		return
	}
	if len(*m) >= max {
		oldest := ""
		for k, t := range *m {
			if oldest == "" || t.Before((*m)[oldest]) {
				oldest = k
			}
		}
		delete(*m, oldest)
	}
	(*m)[key] = at
}

// dropOldest drops the account longest without a good login. Caller holds
// mu.
func (k *Known) dropOldest() {
	oldest := ""
	for a, pr := range k.accounts {
		if oldest == "" || pr.Last.Before(k.accounts[oldest].Last) {
			oldest = a
		}
	}
	delete(k.accounts, oldest)
}

// Accounts is how many accounts tempeh learned of, and how many of them
// are past learning.
func (k *Known) Accounts() (all, learned int) {
	if k == nil {
		return 0, 0
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, pr := range k.accounts {
		if pr.N >= k.opt.Learn {
			learned++
		}
	}
	return len(k.accounts), learned
}

// Forget drops what was not seen again for Forget.
func (k *Known) Forget() {
	if k == nil {
		return
	}
	now := time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	old := func(t time.Time) bool { return now.Sub(t) > k.opt.Forget }
	for a, pr := range k.accounts {
		if old(pr.Last) {
			delete(k.accounts, a)
			continue
		}
		for _, m := range []map[string]time.Time{pr.Countries, pr.Networks, pr.Devices} {
			maps.DeleteFunc(m, func(_ string, t time.Time) bool { return old(t) })
		}
		if !pr.Hosting.IsZero() && old(pr.Hosting) {
			pr.Hosting = time.Time{}
		}
		if !pr.Tor.IsZero() && old(pr.Tor) {
			pr.Tor = time.Time{}
		}
	}
}

// knownVersion is the snapshot's format.
const knownVersion = 1

type knownSnapshot struct {
	Version  int                 `json:"version"`
	Accounts map[string]*profile `json:"accounts"`
}

// Snapshot is what is kept between runs, gzipped JSON.
func (k *Known) Snapshot() ([]byte, error) {
	k.mu.Lock()
	snap := knownSnapshot{Version: knownVersion, Accounts: make(map[string]*profile, len(k.accounts))}
	for a, pr := range k.accounts {
		cp := *pr
		cp.Countries, cp.Networks, cp.Devices = maps.Clone(pr.Countries), maps.Clone(pr.Networks), maps.Clone(pr.Devices)
		snap.Accounts[a] = &cp
	}
	k.mu.Unlock()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(snap); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Restore merges a snapshot in: an account kept twice (the file's and
// Redis's) keeps the most of both.
func (k *Known) Restore(data []byte) error {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(zr, 512<<20))
	if err != nil {
		return err
	}
	var snap knownSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for a, pr := range snap.Accounts {
		if pr == nil || len(a) > 64 {
			continue
		}
		have := k.accounts[a]
		if have == nil {
			if len(k.accounts) >= k.opt.MaxAccounts {
				continue
			}
			k.accounts[a] = pr
			continue
		}
		have.N = max(have.N, pr.N)
		if pr.Last.After(have.Last) {
			have.Last = pr.Last
		}
		for _, m := range []struct {
			into *map[string]time.Time
			from map[string]time.Time
			max  int
		}{{&have.Countries, pr.Countries, maxCountries}, {&have.Networks, pr.Networks, maxNetworks}, {&have.Devices, pr.Devices, maxDevices}} {
			for _, key := range slices.Sorted(maps.Keys(m.from)) {
				see(m.into, key, m.from[key], m.max)
			}
		}
		if pr.Hosting.After(have.Hosting) {
			have.Hosting = pr.Hosting
		}
		if pr.Tor.After(have.Tor) {
			have.Tor = pr.Tor
		}
		if pr.LastCountryAt.After(have.LastCountryAt) {
			have.LastCountry, have.LastCountryAt = pr.LastCountry, pr.LastCountryAt
		}
	}
	return nil
}
