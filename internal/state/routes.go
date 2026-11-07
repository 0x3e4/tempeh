package state

import (
	"slices"
	"strings"
	"time"
)

// RouteEntry sends the requests for a host to an upstream of its own, added
// on the dashboard or through the admin API, next to routes in tempeh.yaml.
// Its fields are those of a route there.
type RouteEntry struct {
	Host        string    `json:"host"`                // a host name or *.domain, normalized
	Upstream    string    `json:"upstream"`            // http:// or https:// URL
	SendHost    string    `json:"send_host,omitempty"` // the Host the upstream gets: "" the visitor's, "upstream" its own, or this
	SNIFromHost bool      `json:"sni_from_host,omitempty"`
	TLSVerify   string    `json:"tls_verify,omitempty"` // full, ignore_expiry or off; "" as upstream_tls_verify
	By          string    `json:"by,omitempty"`
	Added       time.Time `json:"added"`
}

// maxRoutes bounds the routes added at runtime.
const maxRoutes = 500

// Routes holds the routes added at runtime. Snapshot is read on every
// request; a new snapshot means a change.
type Routes struct {
	r *Records[RouteEntry]
}

// NewRoutes loads the routes from file if it exists. An empty file name
// keeps them in memory.
func NewRoutes(file string) (*Routes, error) {
	r, err := newRecords(file, maxRoutes, func(host string, e RouteEntry) bool { return e.Host == host && e.Upstream != "" }, nil)
	if err != nil {
		return nil, err
	}
	return &Routes{r: r}, nil
}

// Snapshot is the routes by host; it must not be changed. Each change
// makes a new map, so a caller can tell a change by the map. A nil Routes
// has none.
func (rt *Routes) Snapshot() map[string]RouteEntry {
	if rt == nil {
		return nil
	}
	return rt.r.Snapshot()
}

// Gen changes whenever the routes do.
func (rt *Routes) Gen() uint64 {
	if rt == nil {
		return 0
	}
	return rt.r.Gen()
}

// List returns the routes, sorted by host.
func (rt *Routes) List() []RouteEntry {
	out := make([]RouteEntry, 0)
	for _, e := range rt.Snapshot() {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b RouteEntry) int { return strings.Compare(a.Host, b.Host) })
	return out
}

// Set adds a route, or replaces the one for the same host.
func (rt *Routes) Set(e RouteEntry) error {
	return rt.r.Put(map[string]RouteEntry{e.Host: e}, false)
}

// Remove takes a route off. It reports whether it was there.
func (rt *Routes) Remove(host string) (bool, error) { return rt.r.Delete(host) }

// Refresh picks up what other workers changed.
func (rt *Routes) Refresh() error { return rt.r.Refresh() }

// Share moves the routes to st, for workers on different hosts.
func (rt *Routes) Share(st Store) error { return rt.r.Share(st) }

// Pend refuses changes until Share; see Records.Pend.
func (rt *Routes) Pend() { rt.r.Pend() }
