package lookup

import (
	"context"
	"log/slog"
	"net/netip"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/intel"
)

// Set holds a Client for every service whose definition has a lookup, as
// the configuration has them now. Known and Consider are called on a
// request's path and take no lock.
type Set struct {
	shared Shared
	log    *slog.Logger

	mu      sync.Mutex // Update and Start
	ctx     context.Context
	cancels map[string]context.CancelFunc
	defs    map[string]*intel.Provider
	clients atomic.Pointer[map[string]*Client[Answer]]
}

// NewSet makes an empty set; shared may be nil.
func NewSet(shared Shared, log *slog.Logger) *Set {
	s := &Set{shared: shared, log: log, cancels: map[string]context.CancelFunc{}, defs: map[string]*intel.Provider{}}
	m := map[string]*Client[Answer]{}
	s.clients.Store(&m)
	return s
}

// Zeros are each lookup's fields at their zero values, for rules
// (engine.SetLookups).
func Zeros(reg *intel.Registry) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, p := range reg.Providers() {
		if p.Lookup != nil {
			out[p.ID] = Zero(p.Lookup.Fields).Values
		}
	}
	return out
}

// Update takes up the definitions and options as the configuration has
// them now (a start or a reload). A service whose lookup is the same keeps
// its client, its queue and its answers, and takes its new options; one
// whose definition changed starts afresh; one gone stops.
func (s *Set) Update(reg *intel.Registry, opts func(id string) Options) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := *s.clients.Load()
	next := map[string]*Client[Answer]{}
	defs := map[string]*intel.Provider{}
	for _, p := range reg.Providers() {
		if p.Lookup == nil {
			continue
		}
		defs[p.ID] = p
		o := opts(p.ID)
		if c, ok := cur[p.ID]; ok && sameLookup(s.defs[p.ID], p) {
			c.Configure(o)
			next[p.ID] = c
			continue
		}
		if cancel := s.cancels[p.ID]; cancel != nil {
			cancel()
		}
		c := New(ServiceFrom(p), o, s.shared, s.log)
		next[p.ID] = c
		if s.ctx != nil {
			s.run(p.ID, c)
		}
	}
	for id, cancel := range s.cancels {
		if _, ok := next[id]; !ok {
			cancel()
			delete(s.cancels, id)
		}
	}
	s.defs = defs
	s.clients.Store(&next)
}

// sameLookup reports whether two definitions ask the same way and read the
// same fields: every part of the lookup and of the key. The client keeps
// the definition it was made from, so anything else needs a new one.
func sameLookup(a, b *intel.Provider) bool {
	if a == nil || b == nil || a.Lookup == nil || b.Lookup == nil {
		return false
	}
	return a.Title == b.Title && reflect.DeepEqual(*a.Lookup, *b.Lookup) && reflect.DeepEqual(a.Key, b.Key)
}

// Start runs the clients' queues until ctx ends, and those Update adds
// later too.
func (s *Set) Start(ctx context.Context) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ctx = ctx
	for id, c := range *s.clients.Load() {
		s.run(id, c)
	}
}

func (s *Set) run(id string, c *Client[Answer]) {
	ctx, cancel := context.WithCancel(s.ctx)
	s.cancels[id] = cancel
	go c.Run(ctx)
}

// Client is the service's client, nil if none has a lookup.
func (s *Set) Client(id string) *Client[Answer] {
	if s == nil {
		return nil
	}
	return (*s.clients.Load())[id]
}

// IDs are the services with a lookup, sorted.
func (s *Set) IDs() []string {
	if s == nil {
		return nil
	}
	m := *s.clients.Load()
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Known is what the services said of addr, by id: only those that were
// asked and answered. It takes no network trip.
func (s *Set) Known(addr netip.Addr) map[string]engine.Looked {
	if s == nil {
		return nil
	}
	var out map[string]engine.Looked
	for id, c := range *s.clients.Load() {
		if a := c.Known(addr); a != nil {
			if out == nil {
				out = map[string]engine.Looked{}
			}
			out[id] = engine.Looked{Found: a.Found, Values: a.Values}
		}
	}
	return out
}

// Consider queues addr with every service that wants it (Client.Wants),
// unless settled says its answer would change nothing: then it counts as
// spared. settled is asked only for a service that wants the address, so
// with every lookup off a request costs an atomic read per service.
func (s *Set) Consider(addr netip.Addr, score int, acted bool, settled func(id string) bool) {
	if s == nil {
		return
	}
	for id, c := range *s.clients.Load() {
		if !c.Wants(addr, score, acted) {
			continue
		}
		if settled(id) {
			c.Skip()
		} else {
			c.Consider(addr, score, acted)
		}
	}
}
