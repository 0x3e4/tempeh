// Package cdnlist reads the address lists the CDNs trusted_proxies knows by
// name publish for the requests they pass on: where they come from, how
// they are read, and what is refused before a list is taken. The release
// script (scripts/cdnranges.go) builds tempeh's own copy from them, and a
// worker refreshes them while it runs (Lists), for a CDN whose proof is
// required: a forged list adds addresses, and without the secret they name
// no client.
package cdnlist

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Source is one CDN's list: where it comes from and how it is read.
type Source struct {
	Name string
	URLs []string
	Note string // where it comes from, in words
	Min  int    // fewer ranges than this means a broken list
	Read func(bodies [][]byte) ([]string, error)
}

// Sources are the CDNs tempeh knows by name, in the order the release
// script writes them.
var Sources = []Source{
	{
		Name: "cloudflare",
		URLs: []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"},
		Note: "https://www.cloudflare.com/ips-v4 and /ips-v6",
		Min:  10,
		Read: lines,
	},
	{
		// Only the addresses CloudFront reaches origins from, not its
		// edges' (CLOUDFRONT), which visitors connect to.
		Name: "cloudfront",
		URLs: []string{"https://ip-ranges.amazonaws.com/ip-ranges.json"},
		Note: "https://ip-ranges.amazonaws.com/ip-ranges.json, service CLOUDFRONT_ORIGIN_FACING",
		Min:  10,
		Read: func(bodies [][]byte) ([]string, error) {
			var l struct {
				Prefixes []struct {
					Prefix  string `json:"ip_prefix"`
					Service string `json:"service"`
				} `json:"prefixes"`
				V6 []struct {
					Prefix  string `json:"ipv6_prefix"`
					Service string `json:"service"`
				} `json:"ipv6_prefixes"`
			}
			if err := json.Unmarshal(bodies[0], &l); err != nil {
				return nil, err
			}
			var all []string
			for _, p := range l.Prefixes {
				if p.Service == "CLOUDFRONT_ORIGIN_FACING" {
					all = append(all, p.Prefix)
				}
			}
			for _, p := range l.V6 {
				if p.Service == "CLOUDFRONT_ORIGIN_FACING" {
					all = append(all, p.Prefix)
				}
			}
			return all, nil
		},
	},
	{
		Name: "fastly",
		URLs: []string{"https://api.fastly.com/public-ip-list"},
		Note: "https://api.fastly.com/public-ip-list",
		Min:  5,
		Read: func(bodies [][]byte) ([]string, error) {
			var l struct {
				V4 []string `json:"addresses"`
				V6 []string `json:"ipv6_addresses"`
			}
			if err := json.Unmarshal(bodies[0], &l); err != nil {
				return nil, err
			}
			return append(l.V4, l.V6...), nil
		},
	},
	{
		// Single addresses, which change as Bunny adds servers: the list a
		// release carries is where a worker starts.
		Name: "bunny",
		URLs: []string{"https://api.bunny.net/system/edgeserverlist/plain", "https://api.bunny.net/system/edgeserverlist/ipv6/plain"},
		Note: "https://api.bunny.net/system/edgeserverlist and /ipv6",
		Min:  50,
		Read: lines,
	},
}

// SourceOf is the source of the CDN name.
func SourceOf(name string) (Source, bool) {
	i := slices.IndexFunc(Sources, func(s Source) bool { return s.Name == name })
	if i < 0 {
		return Source{}, false
	}
	return Sources[i], true
}

func lines(bodies [][]byte) ([]string, error) {
	var all []string
	for _, b := range bodies {
		all = append(all, strings.Fields(string(b))...)
	}
	return all, nil
}

// special are ranges no CDN serves from: private, shared, documentation,
// benchmarking and reserved space.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/8"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// Check parses a list and refuses what no CDN would publish: a range with
// host bits, one wider than a /12 (IPv4) or a /24 (IPv6), one outside
// public space, or fewer than min of them. An address alone is its /32 or
// /128. The ranges come back sorted, each once.
func Check(raw []string, min int) ([]netip.Prefix, error) {
	ps := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		var p netip.Prefix
		var err error
		if strings.Contains(s, "/") {
			p, err = netip.ParsePrefix(s)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(s); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		switch {
		case err != nil:
			return nil, fmt.Errorf("%s is no address or range", short(s))
		case p.Addr().Zone() != "":
			return nil, fmt.Errorf("%s has a zone", short(s))
		case p != p.Masked():
			return nil, fmt.Errorf("%s has host bits set", s)
		case p.Addr().Is4() && p.Bits() < 12, p.Addr().Is6() && p.Bits() < 24:
			return nil, fmt.Errorf("%s is wider than any CDN's range", s)
		case !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() || p.Addr().Is4In6():
			return nil, fmt.Errorf("%s is no public address", s)
		}
		for _, sp := range special {
			if sp.Overlaps(p) {
				return nil, fmt.Errorf("%s is in %s, which no CDN serves from", s, sp)
			}
		}
		ps = append(ps, p)
	}
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	ps = slices.Compact(ps)
	if len(ps) < min {
		return nil, fmt.Errorf("%d ranges, fewer than %d: a broken list", len(ps), min)
	}
	return ps, nil
}

// short quotes what a list held, cut to a length an error may carry.
func short(s string) string {
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	return strconv.Quote(s)
}

// Guard refuses a list that lost half its ranges or grew past twice as
// many (and ten) since before: a list broken at its source. It counts
// ranges only: a list swapped for one as long passes.
func Guard(now, before int) error { return GuardBuiltIn(now, before, 0) }

// GuardBuiltIn is Guard, with the ranges built in (0: none known) as a
// second measure: a list is refused only below half of the shorter one or
// above twice the longer one (and ten). A list forged or cut short once
// so cannot keep the CDN's own out for ever, in either direction.
func GuardBuiltIn(now, before, builtIn int) error {
	low, high := before, before
	if builtIn > 0 {
		low, high = min(before, builtIn), max(before, builtIn)
	}
	switch {
	case low > 0 && now*2 < low:
		if builtIn == 0 {
			return fmt.Errorf("%d ranges, %d before: more than half are gone", now, before)
		}
		return fmt.Errorf("%d ranges, %d before and %d built in: more than half are gone", now, before, builtIn)
	case high > 0 && now > 2*high+10:
		if builtIn == 0 {
			return fmt.Errorf("%d ranges, %d before: more than twice as many", now, before)
		}
		return fmt.Errorf("%d ranges, %d before and %d built in: more than twice as many", now, before, builtIn)
	}
	return nil
}

// Overlap finds a range of one CDN that holds an address of another's:
// a request from it would be taken as either's, with either's proof.
// lists is by CDN; "" when none.
func Overlap(lists map[string][]netip.Prefix) string {
	names := make([]string, 0, len(lists))
	for n := range lists {
		names = append(names, n)
	}
	slices.Sort(names)
	for i, a := range names {
		for _, b := range names[i+1:] {
			for _, p := range lists[a] {
				for _, q := range lists[b] {
					if p.Overlaps(q) {
						return fmt.Sprintf("%s %s and %s %s overlap", a, p, b, q)
					}
				}
			}
		}
	}
	return ""
}

// MaxList is the most a list's download may hold.
const MaxList = 16 << 20

// Client fetches lists: HTTPS only, and a redirect only on the list's own
// host.
func Client(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" || r.URL.Host != via[0].URL.Host || len(via) > 3 {
				return fmt.Errorf("redirected to %s, off the list's own HTTPS host", r.URL.Redacted())
			}
			return nil
		},
	}
}

// Fetch gets one list, no larger than MaxList.
func Fetch(ctx context.Context, c *http.Client, url, userAgent string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("%s: not HTTPS", url)
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxList+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxList {
		return nil, fmt.Errorf("%s: larger than %d MiB", url, MaxList>>20)
	}
	return b, nil
}

// Get fetches, reads and checks a CDN's list.
func Get(ctx context.Context, c *http.Client, s Source, userAgent string) ([]netip.Prefix, error) {
	var bodies [][]byte
	for _, u := range s.URLs {
		b, err := Fetch(ctx, c, u, userAgent)
		if err != nil {
			return nil, err
		}
		bodies = append(bodies, b)
	}
	raw, err := s.Read(bodies)
	if err != nil {
		return nil, err
	}
	return Check(raw, s.Min)
}
