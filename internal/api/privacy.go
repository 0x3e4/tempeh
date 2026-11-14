package api

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/privacy"
)

// With privacy.addresses: pseudonymize the dashboard shows clients by
// pseudonym. An operator acting on one (ban, forgive, always allow) gives
// that pseudonym, which this worker resolves for the clients it saw today
// and yesterday; an address works as ever.

var errUnknownPseudonym = errors.New("this worker does not know that pseudonym (any more): give the address, or act on the worker that saw the client today")

// addrOf is the address an operator named: an address, or a pseudonym this
// worker can resolve.
func (a *API) addrOf(s string) (netip.Addr, error) {
	if privacy.IsPseudonym(s) {
		if addr, ok := a.Edge.Privacy.Address(s); ok {
			return addr, nil
		}
		return netip.Addr{}, errUnknownPseudonym
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, errors.New("invalid ip")
	}
	return addr.Unmap(), nil
}

// clientAddr is the client a request's {ip} names.
func (a *API) clientAddr(w http.ResponseWriter, r *http.Request) (netip.Addr, bool) {
	addr, err := a.addrOf(r.PathValue("ip"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return netip.Addr{}, false
	}
	return addr, true
}

// shown is an address as the audit log and alerts name it: itself, or its
// pseudonym.
func (a *API) shown(s string) string { return a.Edge.Privacy.Of(s) }

// eventFilter is eventFilter with ip= read as the events hold it: with
// pseudonyms, an address becomes its pseudonym, and a network cannot be
// matched (the events name no address).
func (a *API) eventFilter(q url.Values) (func(*events.Event) bool, error) {
	if ip := q.Get("ip"); ip != "" && a.Edge.Privacy != nil && !privacy.IsPseudonym(ip) {
		if _, err := netip.ParsePrefix(ip); err == nil {
			return nil, errors.New("ip: with privacy.addresses: pseudonymize the events name no address, so no network: give one address or its pseudonym")
		}
		c := url.Values{}
		for k, v := range q {
			c[k] = v
		}
		c.Set("ip", a.Edge.Privacy.Of(ip))
		q = c
	}
	return eventFilter(q)
}
