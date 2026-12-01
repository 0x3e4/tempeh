package api

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/edge"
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

var errAddressInside = errors.New("with privacy.addresses: pseudonymize the events name no address: give the address alone (203.0.113.7) or its pseudonym, or the field it is written in (path:, user_agent:)")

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

// Runs of characters an address is written with, looked through for
// addresses inside a word: 127.0.0.1:443, [::1], "from 203.0.113.7".
var (
	ipv4Run = regexp.MustCompile(`[0-9.]+`)
	ipv4Out = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`) // 127.000.000.001 too
	ipv6Run = regexp.MustCompile(`[0-9A-Fa-f:.]+`)
)

// addressSpans finds where s writes an address, alone or inside other
// text: an IPv4 address in any spelling of four dotted numbers, and an
// IPv6 one (::ffff:203.0.113.7 as one).
func addressSpans(s string) [][2]int {
	var out [][2]int
	for _, r := range ipv6Run.FindAllStringIndex(s, -1) {
		v := strings.TrimRight(s[r[0]:r[1]], ".")
		if strings.Count(v, ":") < 2 {
			continue
		}
		if _, err := netip.ParseAddr(v); err == nil {
			out = append(out, [2]int{r[0], r[0] + len(v)})
		}
	}
	for _, r := range ipv4Run.FindAllStringIndex(s, -1) {
		v := strings.Trim(s[r[0]:r[1]], ".")
		start := r[0] + strings.Index(s[r[0]:r[1]], v)
		inside := slices.ContainsFunc(out, func(o [2]int) bool { return o[0] <= start && start < o[1] })
		if ipv4Out.MatchString(v) && !inside {
			out = append(out, [2]int{start, start + len(v)})
		}
	}
	slices.SortFunc(out, func(a, b [2]int) int { return a[0] - b[0] })
	return out
}

// hidesAddress says whether a term writes an address inside other text:
// with a port, in brackets, in a phrase, in a pattern. Under pseudonyms
// it can match nothing, and kept as typed it would carry the address into
// a shared link's scope.
func hidesAddress(t search.Term) bool {
	if !t.Pattern {
		if t.Address() {
			return false
		}
		if p, err := netip.ParsePrefix(t.Value); err == nil && p.Bits() == p.Addr().BitLen() {
			return false
		}
	}
	return len(addressSpans(t.Value)) > 0
}

// maskAddresses writes each address inside s as show has it.
func maskAddresses(s string, show func(string) string) string {
	var b strings.Builder
	last := 0
	for _, sp := range addressSpans(s) {
		b.WriteString(s[last:sp[0]])
		b.WriteString(show(s[sp[0]:sp[1]]))
		last = sp[1]
	}
	return b.String() + s[last:]
}

// addressField says whether a search field holds client addresses that an
// event keeps as pseudonyms: the client's, a word anywhere, and the headers
// that carry addresses (headers.x-forwarded-for).
func addressField(f string) bool {
	if h, ok := strings.CutPrefix(f, "headers."); ok {
		return edge.IsAddressHeader(h)
	}
	return f == "" || f == "client_ip"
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
			if t.Network() || addressField(t.Field) && addressLike(t) {
				return nil, errors.New("q: " + t.Field + ":" + t.Value + ": " + errNoNetworks.Error())
			}
			if addressField(t.Field) && hidesAddress(t) {
				return nil, errors.New("q: " + t.Value + ": " + errAddressInside.Error())
			}
		}
		c.Set("q", query.Rewrite(func(t search.Term) (string, bool) {
			if !addressField(t.Field) || t.Pattern {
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
