package api

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/search"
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

// remote names where a request to the admin API or the dashboard came
// from, for the audit log: "remote" is the client, and "peer" the proxy
// that connected, when one in trusted_proxies said who the client is
// (X-Forwarded-For). Both are shown as privacy.addresses keeps addresses,
// without the port, which says nothing about who it was.
func (a *API) remote(r *http.Request) []any {
	if a.Edge == nil {
		return []any{"remote", r.RemoteAddr}
	}
	client, peer := a.Edge.Forwarded(r)
	switch {
	case !client.IsValid(): // not an address (a pipe, a test): nothing to hide or to cut
		return []any{"remote", r.RemoteAddr}
	case client != peer:
		return []any{"remote", a.shown(client.String()), "peer", a.shown(peer.String())}
	}
	return []any{"remote", a.shown(client.String())}
}

// eventFilter is eventFilter with the filters read as the events hold
// them (asHeld).
func (a *API) eventFilter(q url.Values) (func(*events.Event) bool, error) {
	q, err := a.asHeld(q)
	if err != nil {
		return nil, err
	}
	return eventFilter(q)
}

var errNoNetworks = errors.New("with privacy.addresses: pseudonymize the events name no address, so no network: give one address or its pseudonym")

// addressLike says whether a term names addresses more than one: a
// network (203.0.113.0/24), or a pattern of one (203.0.113.*, 2001:db8:*).
// Under pseudonyms it can match nothing, and kept as typed it would carry
// an address into a shared link's scope.
func addressLike(t search.Term) bool {
	if p, err := netip.ParsePrefix(t.Value); err == nil {
		return p.Bits() < p.Addr().BitLen() // ::ffff:203.0.113.0/120 too
	}
	return t.Pattern && strings.ContainsAny(t.Value, ".:") && strings.ContainsAny(t.Value, "0123456789") &&
		strings.Trim(t.Value, "*?0123456789.:abcdefABCDEF") == ""
}

// asHeld returns the filters as the events hold what they name: with
// pseudonyms, an address in ip= or in the query (ip:203.0.113.7, or the
// address as a word) becomes its pseudonym, and a network or a pattern of
// addresses cannot be matched (the events name no address).
func (a *API) asHeld(q url.Values) (url.Values, error) {
	if a.Edge.Privacy == nil {
		return q, nil
	}
	c := url.Values{}
	for k, v := range q {
		c[k] = v
	}
	if ip := q.Get("ip"); ip != "" && !privacy.IsPseudonym(ip) {
		if _, err := netip.ParsePrefix(ip); err == nil {
			return nil, errors.New("ip: " + errNoNetworks.Error())
		}
		c.Set("ip", a.Edge.Privacy.Of(ip))
	}
	if s := q.Get("q"); s != "" {
		query, err := search.Parse(s)
		if err != nil {
			return nil, errors.New("q: " + err.Error())
		}
		for _, t := range query.Terms() {
			if t.Network() || (t.Field == "" || t.Field == "client_ip") && addressLike(t) {
				return nil, errors.New("q: " + t.Field + ":" + t.Value + ": " + errNoNetworks.Error())
			}
		}
		c.Set("q", query.Rewrite(func(t search.Term) (string, bool) {
			if t.Field != "client_ip" && t.Field != "" || t.Pattern {
				return "", false
			}
			if p, err := netip.ParsePrefix(t.Value); err == nil && p.Bits() == p.Addr().BitLen() {
				return a.Edge.Privacy.Of(p.Addr().Unmap().String()), true // a /32 or /128 is its address
			}
			if t.Address() {
				return a.Edge.Privacy.Of(t.Value), true
			}
			return "", false
		}))
	}
	return c, nil
}
