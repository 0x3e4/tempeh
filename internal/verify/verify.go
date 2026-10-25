// Package verify confirms crawler identities with forward-confirmed reverse
// DNS, the method the major search engines document: the client address
// must resolve to a host under the operator's domain, and that host must
// resolve back to the same address.
package verify

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Domains lists the reverse-DNS suffixes per crawler name (as reported by
// the classify package). Crawlers not listed cannot be verified this way.
//
// Every suffix must be a zone only the crawler operator can create hosts
// in. Hosting zones such as googleusercontent.com (where every Compute
// Engine VM gets a forward-confirmed reverse record) or amazonaws.com would
// let anyone with a cloud VM pass as the crawler.
var Domains = map[string][]string{
	"Googlebot":   {".googlebot.com", ".google.com"},
	"Bingbot":     {".search.msn.com"},
	"Applebot":    {".applebot.apple.com"},
	"YandexBot":   {".yandex.ru", ".yandex.net", ".yandex.com"},
	"Baiduspider": {".baidu.com", ".baidu.jp"},
	"PetalBot":    {".petalsearch.com"},
}

// resolver is the subset of *net.Resolver used here (replaceable in tests).
type resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type entry struct {
	ok      bool
	expires time.Time
}

// Verifier caches results per (crawler, address). Lookups run inline with a
// short timeout and a concurrency cap; when the cap is reached the request
// is treated as unverified rather than queued, so claiming to be a crawler
// from many addresses cannot pile up DNS work.
type Verifier struct {
	resolver resolver
	timeout  time.Duration
	sem      chan struct{}

	mu    sync.Mutex
	cache map[string]entry
	max   int
}

// New returns a verifier with a cache of up to maxEntries results.
func New(maxEntries int) *Verifier {
	return &Verifier{
		resolver: net.DefaultResolver,
		timeout:  500 * time.Millisecond,
		sem:      make(chan struct{}, 32),
		cache:    make(map[string]entry),
		max:      maxEntries,
	}
}

// Verify reports whether ip belongs to the named crawler.
func (v *Verifier) Verify(bot, ip string) bool {
	suffixes, ok := Domains[bot]
	if !ok {
		return false
	}
	key := bot + "|" + ip
	now := time.Now()
	v.mu.Lock()
	if e, ok := v.cache[key]; ok && now.Before(e.expires) {
		v.mu.Unlock()
		return e.ok
	}
	v.mu.Unlock()

	select {
	case v.sem <- struct{}{}:
		defer func() { <-v.sem }()
	default:
		return false
	}
	ok = v.lookup(ip, suffixes)
	ttl := time.Hour
	if ok {
		ttl = 6 * time.Hour
	}
	v.mu.Lock()
	if len(v.cache) >= v.max {
		for k := range v.cache { // random eviction
			delete(v.cache, k)
			break
		}
	}
	v.cache[key] = entry{ok, now.Add(ttl)}
	v.mu.Unlock()
	return ok
}

func (v *Verifier) lookup(ip string, suffixes []string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), v.timeout)
	defer cancel()
	names, err := v.resolver.LookupAddr(ctx, ip)
	if err != nil {
		return false
	}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if !hasSuffix(name, suffixes) {
			continue
		}
		ips, err := v.resolver.LookupNetIP(ctx, "ip", name)
		if err != nil {
			continue
		}
		for _, a := range ips {
			if a.Unmap() == addr.Unmap() {
				return true
			}
		}
	}
	return false
}

func hasSuffix(name string, suffixes []string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}
