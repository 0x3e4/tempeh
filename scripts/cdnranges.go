//go:build ignore

// cdnranges makes internal/config/proxies_list.go, the ranges of the
// proxies trusted_proxies knows by name, from the lists the CDNs publish.
// Run it before a release, and review the change like any other:
//
//	go run scripts/cdnranges.go        # writes the file, says what changed
//	go run scripts/cdnranges.go -n     # only says what would change
//	go run scripts/cdnranges.go -force # takes a list that shrank by half or doubled
//
// tempeh never fetches these at run time: whoever could change a list
// could name any client in X-Forwarded-For. So every list is checked
// before it is written: only public, masked prefixes no wider than a /12
// (IPv4) or a /24 (IPv6), no two CDNs sharing an address, at least a
// handful each, and none that lost half its ranges or grew past twice
// as many since the last run.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

const out = "internal/config/proxies_list.go"

// source is one CDN's list: where it comes from and how it is read.
type source struct {
	name string
	urls []string
	note string // the comment above it in the file
	min  int    // fewer ranges than this means a broken list
	read func(bodies [][]byte) ([]string, error)
}

var sources = []source{
	{
		name: "cloudflare",
		urls: []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"},
		note: "https://www.cloudflare.com/ips-v4 and /ips-v6",
		min:  10,
		read: func(bodies [][]byte) ([]string, error) {
			var all []string
			for _, b := range bodies {
				all = append(all, strings.Fields(string(b))...)
			}
			return all, nil
		},
	},
	{
		// Only the addresses CloudFront reaches origins from, not its
		// edges' (CLOUDFRONT), which visitors connect to.
		name: "cloudfront",
		urls: []string{"https://ip-ranges.amazonaws.com/ip-ranges.json"},
		note: "https://ip-ranges.amazonaws.com/ip-ranges.json, service CLOUDFRONT_ORIGIN_FACING",
		min:  10,
		read: func(bodies [][]byte) ([]string, error) {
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
		name: "fastly",
		urls: []string{"https://api.fastly.com/public-ip-list"},
		note: "https://api.fastly.com/public-ip-list",
		min:  5,
		read: func(bodies [][]byte) ([]string, error) {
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

func main() {
	dry := flag.Bool("n", false, "only say what would change")
	force := flag.Bool("force", false, "take a list that lost half its ranges or grew past twice as many")
	flag.Parse()
	old, err := previous()
	if err != nil {
		fail(err)
	}
	lists := map[string][]netip.Prefix{}
	for _, s := range sources {
		var bodies [][]byte
		for _, u := range s.urls {
			b, err := fetch(u)
			if err != nil {
				fail(fmt.Errorf("%s: %w", s.name, err))
			}
			bodies = append(bodies, b)
		}
		raw, err := s.read(bodies)
		if err != nil {
			fail(fmt.Errorf("%s: %w", s.name, err))
		}
		ps, err := check(raw, s.min)
		if err != nil {
			fail(fmt.Errorf("%s: %w", s.name, err))
		}
		if n := len(old[s.name]); n > 0 && len(ps)*2 < n && !*force {
			fail(fmt.Errorf("%s: %d ranges, %d before: more than half are gone (-force takes it)", s.name, len(ps), n))
		}
		if n := len(old[s.name]); n > 0 && len(ps) > 2*n+10 && !*force {
			fail(fmt.Errorf("%s: %d ranges, %d before: more than twice as many (-force takes it)", s.name, len(ps), n))
		}
		lists[s.name] = ps
	}
	if err := disjoint(lists); err != nil {
		fail(err)
	}
	changed := false
	for _, s := range sources {
		var now []string
		for _, p := range lists[s.name] {
			now = append(now, p.String())
		}
		for _, p := range now {
			if !slices.Contains(old[s.name], p) {
				fmt.Printf("%s + %s\n", s.name, p)
				changed = true
			}
		}
		for _, p := range old[s.name] {
			if !slices.Contains(now, p) {
				fmt.Printf("%s - %s\n", s.name, p)
				changed = true
			}
		}
	}
	if !changed {
		fmt.Println("no change")
		return
	}
	if *dry {
		return
	}
	src, err := render(lists)
	if err != nil {
		fail(err)
	}
	if err := os.WriteFile(out, src, 0o644); err != nil {
		fail(err)
	}
	fmt.Println("wrote", out)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "cdnranges:", err)
	os.Exit(1)
}

// fetch gets one list, over HTTPS only and no larger than 16 MiB.
func fetch(u string) ([]byte, error) {
	c := &http.Client{
		Timeout: time.Minute,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" || r.URL.Host != via[0].URL.Host {
				return fmt.Errorf("redirected to %s, off the list's own HTTPS host", r.URL.Redacted())
			}
			return nil
		},
	}
	resp, err := c.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", u, resp.Status)
	}
	const max = 16 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("%s: larger than 16 MiB", u)
	}
	return b, nil
}

// check parses a list and refuses what no CDN would publish; the ranges
// come back sorted, each once.
func check(raw []string, min int) ([]netip.Prefix, error) {
	var ps []netip.Prefix
	for _, s := range raw {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		switch {
		case err != nil:
			return nil, err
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
		if !slices.Contains(ps, p) {
			ps = append(ps, p)
		}
	}
	if len(ps) < min {
		return nil, fmt.Errorf("%d ranges, fewer than %d: a broken list", len(ps), min)
	}
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return ps, nil
}

// disjoint refuses two CDNs that share an address: a request from it
// would be taken as either's, with either's proof.
func disjoint(lists map[string][]netip.Prefix) error {
	for i, a := range sources {
		for _, b := range sources[i+1:] {
			for _, p := range lists[a.name] {
				for _, q := range lists[b.name] {
					if p.Overlaps(q) {
						return fmt.Errorf("%s %s and %s %s overlap", a.name, p, b.name, q)
					}
				}
			}
		}
	}
	return nil
}

// previous reads the ranges of the file as it stands.
func previous() (map[string][]string, error) {
	b, err := os.ReadFile(out)
	if errors.Is(err, os.ErrNotExist) {
		return map[string][]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	old := map[string][]string{}
	name := ""
	block := regexp.MustCompile(`^\s*"([a-z]+)": \{`)
	quoted := regexp.MustCompile(`"([0-9a-f.:/]+)"`)
	for _, l := range strings.Split(string(b), "\n") {
		if m := block.FindStringSubmatch(l); m != nil {
			name = m[1]
			continue
		}
		if name == "" {
			continue
		}
		for _, m := range quoted.FindAllStringSubmatch(l, -1) {
			old[name] = append(old[name], m[1])
		}
	}
	return old, nil
}

func render(lists map[string][]netip.Prefix) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("// Code generated by scripts/cdnranges.go; DO NOT EDIT.\n\n")
	b.WriteString("package config\n\n")
	b.WriteString("// namedProxies are the proxies tempeh knows by name, for trusted_proxies:\n")
	b.WriteString("// the addresses they publish for the requests they pass on, as of\n")
	fmt.Fprintf(&b, "// %s. Built in and updated with tempeh's releases\n", time.Now().UTC().Format("2006-01-02"))
	b.WriteString("// (scripts/cdnranges.go): fetched at run time, whoever could change a\n")
	b.WriteString("// list could set X-Forwarded-For.\n")
	b.WriteString("var namedProxies = map[string][]string{\n")
	for _, s := range sources {
		fmt.Fprintf(&b, "\t// %s\n\t%q: {\n", s.note, s.name)
		for i, p := range lists[s.name] {
			if i%4 == 0 {
				b.WriteString("\t\t")
			}
			fmt.Fprintf(&b, "%q,", p.String())
			if i%4 == 3 || i == len(lists[s.name])-1 {
				b.WriteString("\n")
			} else {
				b.WriteString(" ")
			}
		}
		b.WriteString("\t},\n")
	}
	b.WriteString("}\n")
	return format.Source(b.Bytes())
}
