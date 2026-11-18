package state

import (
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
)

// What an upstream address can be put in, besides taking requests.
const (
	// ServerDrain takes no new requests, but those of visitors stuck to it
	// (balance.sticky: cookie); what it has in flight finishes.
	ServerDrain = "drain"
	// ServerMaintenance takes nothing.
	ServerMaintenance = "maintenance"
)

// ServerState holds an upstream address out of the way: drained or in
// maintenance, on every worker and in every upstream that has it.
type ServerState struct {
	Address string    `json:"address"` // scheme://host:port (ServerAddress)
	State   string    `json:"state"`   // ServerDrain or ServerMaintenance
	Reason  string    `json:"reason,omitempty"`
	By      string    `json:"by,omitempty"`
	Since   time.Time `json:"since"`
	Until   time.Time `json:"until,omitzero"` // zero: until it is set ready
}

// maxServers bounds the addresses held at once.
const maxServers = 1000

// Servers holds the upstream addresses drained or in maintenance, kept in a
// file next to the bans, or in Redis with several workers on several
// hosts. State is asked on every request that goes upstream.
type Servers struct {
	r   *Records[ServerState]
	now func() time.Time
}

// NewServers loads the states from file if it exists ("" keeps them in
// memory).
func NewServers(file string) (*Servers, error) {
	r, err := newRecords(file, maxServers, func(addr string, e ServerState) bool {
		a, err := ServerAddress(addr)
		return err == nil && a == addr && e.Address == addr && (e.State == ServerDrain || e.State == ServerMaintenance)
	}, nil)
	if err != nil {
		return nil, err
	}
	return &Servers{r: r, now: time.Now}, nil
}

// ServerAddress is the form an upstream address is held under: the scheme,
// the host in lower case and the port, given or the scheme's
// ("http://app-a:8080", "https://10.0.0.5:443"). Path, query and
// credentials are no part of it: an address is a machine and a port.
func ServerAddress(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("an address is http:// or https:// and a host, such as http://app-a:8080")
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port), nil
}

// State is what addr (as ServerAddress gives it) is held in, if anything.
// A nil Servers holds nothing.
func (s *Servers) State(addr string) (ServerState, bool) {
	if s == nil {
		return ServerState{}, false
	}
	e, ok := s.r.Snapshot()[addr]
	if !ok || !e.Until.IsZero() && !s.now().Before(e.Until) {
		return ServerState{}, false
	}
	return e, true
}

// List returns the addresses held, sorted, without those whose time is up.
func (s *Servers) List() []ServerState {
	out := []ServerState{}
	if s == nil {
		return out
	}
	for addr := range s.r.Snapshot() {
		if e, ok := s.State(addr); ok {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b ServerState) int { return strings.Compare(a.Address, b.Address) })
	return out
}

// Set holds an address, or changes what it is held in.
func (s *Servers) Set(e ServerState) error {
	return s.r.Put(map[string]ServerState{e.Address: e}, false)
}

// Ready lets an address take requests again. It reports whether it was
// held.
func (s *Servers) Ready(addr string) (bool, error) { return s.r.Delete(addr) }

// Refresh picks up what other workers changed.
func (s *Servers) Refresh() error { return s.r.Refresh() }

// Share moves the states to st, for workers on different hosts.
func (s *Servers) Share(st Store) error { return s.r.Share(st) }

// Pend refuses changes until Share; see Records.Pend.
func (s *Servers) Pend() { s.r.Pend() }

// Gen grows with every change, here or from another worker: the
// dashboard's live stream watches it. A nil Servers has none.
func (x *Servers) Gen() uint64 {
	if x == nil {
		return 0
	}
	return x.r.Gen()
}
