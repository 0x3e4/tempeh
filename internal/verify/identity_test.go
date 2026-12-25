package verify

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// oneDNS answers every lookup of a test the same way.
type oneDNS struct {
	names  []string
	err    error
	addrs  []netip.Addr
	addErr error
}

func (d oneDNS) LookupAddr(context.Context, string) ([]string, error) { return d.names, d.err }
func (d oneDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return d.addrs, d.addErr
}

// A claim is refuted only by an answer: the operator's current list without
// the address, or a name that is someone else's; "no name" is none. What could not be checked,
// and an address that need not be the client's, refute nothing, or an
// outage would turn the real crawler away.
func TestRefuted(t *testing.T) {
	const (
		vm     = "34.66.1.2" // a cloud machine anyone can rent
		google = "66.249.66.1"
	)
	ip := netip.MustParseAddr
	noName := oneDNS{err: &net.DNSError{Err: "no such host", IsNotFound: true}}
	down := oneDNS{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}
	rented := oneDNS{names: []string{"2.1.66.34.bc.googleusercontent.com."}, addrs: []netip.Addr{ip(vm)}}
	forged := oneDNS{names: []string{"crawl-66-249-66-1.googlebot.com."}, addrs: []netip.Addr{ip(google)}}
	genuine := oneDNS{names: []string{"crawl-66-249-66-1.googlebot.com."}, addrs: []netip.Addr{ip(google)}}

	const url = "https://bots.example.com/google.json"
	list := func(age time.Duration) map[string]cachedList {
		return map[string]cachedList{url: {Fetched: time.Now().Add(-age), Prefixes: []netip.Prefix{netip.MustParsePrefix("66.249.64.0/19")}}}
	}
	fresh, stale, none := list(time.Hour), list(30*24*time.Hour), map[string]cachedList{}

	cases := []struct {
		name    string
		bot, ip string
		dns     resolver
		lists   map[string]cachedList
		xff     string
		by      string
		known   bool
		refuted bool
	}{
		{"a rented machine", "Googlebot", vm, rented, fresh, "", "", true, true},
		{"no name", "Googlebot", vm, noName, fresh, "", "", true, true},
		{"its own DNS made to hang", "Googlebot", vm, down, fresh, "", "", true, true},
		{"another's name, no list yet", "Googlebot", vm, rented, none, "", "", true, true},
		{"a forged name, no list yet", "Googlebot", vm, forged, none, "", "", true, true},
		{"the real one", "Googlebot", google, down, fresh, "", "ip_ranges", true, false},
		{"the real one, not in the list yet", "Googlebot", google, genuine, none, "", "dns", true, false},

		{"DNS down, no list yet", "Googlebot", google, down, none, "", "", true, false},
		{"DNS down, an old list", "Googlebot", vm, down, stale, "", "", true, false},
		{"a resolver that knows no names, no list yet", "Googlebot", google, noName, none, "", "", true, false},
		{"a resolver that knows no names, an old list", "Googlebot", vm, noName, stale, "", "", true, false},
		{"a forged name, its own DNS made to hang", "Googlebot", vm,
			oneDNS{names: forged.names, addErr: down.err}, none, "", "", true, false},

		{"a private address", "Googlebot", "172.17.0.1", noName, fresh, "", "", true, false},
		{"loopback", "Googlebot", "127.0.0.1", noName, fresh, "", "", true, false},
		{"a carrier's shared address", "Googlebot", "100.64.0.9", noName, fresh, "", "", true, false},
		{"a CDN", "Googlebot", "104.16.0.7", noName, fresh, "", "", true, false},
		{"forwarded for the real one", "Googlebot", vm, noName, fresh, "10.0.0.1, " + google, "", true, false},
		{"forwarded with a port", "Googlebot", vm, noName, fresh, google + ":4711", "", true, false},
		{"forwarded for another", "Googlebot", vm, noName, fresh, "8.8.8.8, x", "", true, true},

		{"no list for it, no name", "YandexBot", vm, noName, fresh, "", "", true, false},
		{"no list for it, DNS down", "YandexBot", vm, down, fresh, "", "", true, false},
		{"no list for it, another's name", "YandexBot", vm, rented, fresh, "", "", true, true},
		{"no way to check", "Meta-ExternalAgent", vm, noName, fresh, "", "", false, false},
	}
	for _, c := range cases {
		dns := New(10)
		dns.resolver = c.dns
		ranges := NewRanges([]Source{{URL: url, Bots: []string{"Googlebot"}}}, "")
		ranges.lists = c.lists
		ranges.index()
		id := &Identity{DNS: dns, Ranges: ranges, Relay: func(a netip.Addr) bool { return a == ip("104.16.0.7") }}
		r := &engine.Request{ClientIP: c.ip, Headers: map[string]string{}}
		if c.xff != "" {
			r.Headers["x-forwarded-for"] = c.xff
		}
		for range 2 { // looked up, then remembered
			if by, known, refuted := id.Bot(c.bot, r); by != c.by || known != c.known || refuted != c.refuted {
				t.Errorf("%s: by %q, known %v, refuted %v; want %q, %v, %v", c.name, by, known, refuted, c.by, c.known, c.refuted)
			}
		}
	}

	// A bot in two lists: both have to be there.
	ranges := NewRanges([]Source{{URL: url, Bots: []string{"Googlebot"}}, {URL: url + "?2", Bots: []string{"Googlebot"}}}, "")
	ranges.lists = fresh
	ranges.index()
	r := &engine.Request{ClientIP: vm}
	if _, known, refuted := (&Identity{Ranges: ranges}).Bot("Googlebot", r); !known || refuted {
		t.Errorf("one of two lists: known %v, refuted %v", known, refuted)
	}
	// Neither part: nothing to say.
	if by, known, refuted := (&Identity{}).Bot("Googlebot", r); by != "" || known || refuted {
		t.Errorf("no checks: %q %v %v", by, known, refuted)
	}
}
