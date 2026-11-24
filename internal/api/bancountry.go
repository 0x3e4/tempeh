package api

import (
	"net/netip"

	"github.com/0x3e4/tempeh/internal/events"
)

// banCountry is where a banned address or network is: the GeoIP database's
// country, or else for an address the one its latest decision in memory
// names (a country header such as CF-IPCountry names it only on requests).
// "" when neither knows, and for ja4 and swarm bans, which have no place.
func (a *API) banCountry(kind, value string) string {
	addr, ok := banAddr(kind, value)
	if !ok {
		return ""
	}
	if c := a.Edge.Geo.Country(addr); c != "" {
		return c
	}
	if kind != "ip" || a.Edge.Events == nil {
		return ""
	}
	shown := a.shown(addr.String()) // as the event log names it
	for _, ev := range a.Edge.Events.Recent(1, func(e *events.Event) bool {
		return e.Request.ClientIP == shown && e.Request.Client.Country != ""
	}) {
		return ev.Request.Client.Country
	}
	return ""
}

// banAddr is the address a ban of kind ip or cidr is about: the address,
// or the network's first.
func banAddr(kind, value string) (netip.Addr, bool) {
	switch kind {
	case "ip":
		a, err := netip.ParseAddr(value)
		return a.Unmap(), err == nil
	case "cidr":
		p, err := netip.ParsePrefix(value)
		return p.Masked().Addr().Unmap(), err == nil
	}
	return netip.Addr{}, false
}
