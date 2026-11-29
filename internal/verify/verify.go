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
	"Bytespider":  {".bytedance.com"}, // zhanzhang.toutiao.com/docs/intro/26899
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

	mu       sync.Mutex
	cache    map[string]entry
	inflight map[netip.Prefix]int // lookups in progress per network
	max      int
}

// New returns a verifier with a cache of up to maxEntries results.
func New(maxEntries int) *Verifier {
	return &Verifier{
		resolver: net.DefaultResolver,
		timeout:  500 * time.Millisecond,
		sem:      make(chan struct{}, 32),
		cache:    make(map[string]entry),
		inflight: make(map[netip.Prefix]int),
		max:      maxEntries,
	}
}

// Verify reports whether ip belongs to the named crawler.
func (v *Verifier) Verify(bot, ip string) bool {
	suffixes, ok := Domains[bot]
	if !ok {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	key := bot + "|" + addr.String()
	// Failures are also remembered for the whole /64 (IPv6) so an attacker
	// cannot make every request a fresh, slow lookup by rotating addresses.
	failKey := bot + "|fail|" + prefix(addr, 64, 32).String()
	now := time.Now()
	v.mu.Lock()
	for _, k := range []string{key, failKey} {
		if e, ok := v.cache[k]; ok && now.Before(e.expires) {
			v.mu.Unlock()
			return e.ok
		}
	}
	// At most perNetwork lookups at a time per /48 (IPv6) or /24 (IPv4):
	// one attacker network cannot occupy the shared lookup slots and starve
	// verification of the real crawler's addresses.
	net := prefix(addr, 48, 24)
	if v.inflight[net] >= perNetwork {
		v.mu.Unlock()
		return false
	}
	v.inflight[net]++
	v.mu.Unlock()
	defer func() {
		v.mu.Lock()
		if v.inflight[net]--; v.inflight[net] <= 0 {
			delete(v.inflight, net)
		}
		v.mu.Unlock()
	}()

	select {
	case v.sem <- struct{}{}:
		defer func() { <-v.sem }()
	default:
		return false
	}
	ok = v.lookup(addr.String(), suffixes)
	v.mu.Lock()
	v.store(key, ok, now)
	if !ok {
		v.store(failKey, false, now)
	}
	v.mu.Unlock()
	return ok
}

// perNetwork bounds concurrent lookups per /48 or /24.
const perNetwork = 2

func prefix(a netip.Addr, bits6, bits4 int) netip.Prefix {
	bits := bits6
	if a.Is4() {
		bits = bits4
	}
	p, _ := a.Prefix(bits)
	return p
}

// store caches a result; caller holds mu.
func (v *Verifier) store(key string, ok bool, now time.Time) {
	ttl := time.Hour
	if ok {
		ttl = 6 * time.Hour
	}
	if len(v.cache) >= v.max {
		for k := range v.cache { // random eviction
			delete(v.cache, k)
			break
		}
	}
	v.cache[key] = entry{ok, now.Add(ttl)}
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
