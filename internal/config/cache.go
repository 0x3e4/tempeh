package config

import (
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/cache"
)

// CacheConfig says which hosts tempeh keeps upstream answers of, to
// answer from them and spare the upstream (docs "Caching").
type CacheConfig struct {
	// Hosts are the names (or *.domain) whose answers are kept; "*" all
	// tempeh serves. Empty: none, the default.
	Hosts []string `yaml:"hosts"`
	// MaxMB is the memory each worker keeps answers in (default 256);
	// MaxObjectMB the largest answer kept (default 8).
	MaxMB       int `yaml:"max_mb"`
	MaxObjectMB int `yaml:"max_object_mb"`
	// StaleIfError is how long past its time an answer stands in for an
	// upstream that fails, unless the upstream says otherwise (default
	// 1h; 0: never).
	StaleIfError *time.Duration `yaml:"stale_if_error"`
	// Rules keep, or never keep, a host's paths whatever the upstream
	// says: the first that matches decides.
	Rules []CacheRule `yaml:"rules"`
}

// CacheRule is how the answers of some paths are kept.
type CacheRule struct {
	// Host is a name or *.domain; empty: every host of cache.hosts.
	Host string `yaml:"host"`
	// Path is matched against the request's normalized path, segment by
	// segment, as costs.routes are: "*" one segment or part of one
	// ("*.css"), a final "**" any number of them.
	Path string `yaml:"path"`
	// TTL keeps an answer of the paths this long, whatever the upstream
	// says of its time; what it forbids (no-store, private, no-cache, a
	// cookie set) still is not kept.
	TTL time.Duration `yaml:"ttl"`
	// IgnoreCookies: the paths are the same for everyone. Their requests
	// go upstream without cookies, and one with cookies is answered from
	// the cache too.
	IgnoreCookies bool `yaml:"ignore_cookies"`
	// Bypass: never kept, never answered from the cache.
	Bypass bool `yaml:"bypass"`
}

// Defaults and bounds of cache.
const (
	defaultCacheMB       = 256
	defaultCacheObjectMB = 8
	maxCacheRules        = 1000
	defaultStaleIfError  = time.Hour
)

// cacheRule is a CacheRule, compiled.
type cacheRule struct {
	host string // normalized; "" every host
	segs []string
	CacheRule
}

func (c *Config) loadCache() error {
	cc := &c.Cache
	c.cacheHosts, c.cacheRules = nil, nil
	for _, h := range cc.Hosts {
		if strings.TrimSpace(h) == "*" {
			c.cacheHosts = append(c.cacheHosts, "*")
			continue
		}
		n, ok := HostPattern(h)
		if !ok {
			return fmt.Errorf("cache.hosts: %q is not a host name, an address, *.domain or *", h)
		}
		c.cacheHosts = append(c.cacheHosts, n)
	}
	if cc.MaxMB == 0 {
		cc.MaxMB = defaultCacheMB
	}
	if cc.MaxObjectMB == 0 {
		cc.MaxObjectMB = defaultCacheObjectMB
	}
	switch {
	case cc.MaxMB < 1 || cc.MaxMB > 1<<16:
		return fmt.Errorf("cache.max_mb: between 1 and %d", 1<<16)
	case cc.MaxObjectMB < 1 || cc.MaxObjectMB > cc.MaxMB:
		return fmt.Errorf("cache.max_object_mb: between 1 and cache.max_mb (%d)", cc.MaxMB)
	}
	if cc.StaleIfError == nil {
		d := defaultStaleIfError
		cc.StaleIfError = &d
	}
	if *cc.StaleIfError < 0 || *cc.StaleIfError > 7*24*time.Hour {
		return fmt.Errorf("cache.stale_if_error: between 0 and 168h")
	}
	if len(cc.Rules) > maxCacheRules {
		return fmt.Errorf("cache.rules: at most %d", maxCacheRules)
	}
	for i, r := range cc.Rules {
		where := fmt.Sprintf("cache.rules[%d]", i)
		cr := cacheRule{CacheRule: r}
		if r.Host != "" {
			n, ok := HostPattern(r.Host)
			if !ok {
				return fmt.Errorf("%s.host: %q is not a host name, an address or *.domain", where, r.Host)
			}
			cr.host = n
		}
		if !strings.HasPrefix(r.Path, "/") {
			return fmt.Errorf("%s.path: must start with /", where)
		}
		cr.segs = strings.Split(r.Path[1:], "/")
		for j, s := range cr.segs {
			if s == "**" && j != len(cr.segs)-1 {
				return fmt.Errorf("%s.path: ** only at the end", where)
			}
			if _, err := path.Match(s, ""); err != nil {
				return fmt.Errorf("%s.path: %w", where, err)
			}
		}
		switch {
		case r.Bypass && (r.TTL != 0 || r.IgnoreCookies):
			return fmt.Errorf("%s: bypass keeps nothing: no ttl, no ignore_cookies", where)
		case !r.Bypass && r.TTL <= 0 && !r.IgnoreCookies:
			return fmt.Errorf("%s: a ttl, ignore_cookies or bypass", where)
		case r.TTL < 0 || r.TTL > 365*24*time.Hour:
			return fmt.Errorf("%s.ttl: between 0 and 8760h", where)
		}
		c.cacheRules = append(c.cacheRules, cr)
	}
	return nil
}

// CacheOn reports whether tempeh keeps answers of host (normalized).
func (c *Config) CacheOn(host string) bool {
	if len(c.cacheHosts) == 0 || !c.Serves(host) {
		return false
	}
	for _, h := range c.cacheHosts {
		if h == "*" || HostMatches([]string{h}, host) {
			return true
		}
	}
	return false
}

// CacheFor is how a request for host (normalized) and the normalized path
// p is kept: ok is false where nothing is (a host cache.hosts does not
// name, a path a rule bypasses).
func (c *Config) CacheFor(host, p string) (pol cache.Policy, ok bool) {
	if !c.CacheOn(host) {
		return pol, false
	}
	pol.StaleIfError = *c.Cache.StaleIfError
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for _, r := range c.cacheRules {
		if r.host != "" && !HostMatches([]string{r.host}, host) || !segsMatch(r.segs, segs) {
			continue
		}
		if r.Bypass {
			return pol, false
		}
		pol.TTL, pol.IgnoreCookies = r.TTL, r.IgnoreCookies
		break
	}
	return pol, true
}

// segsMatch matches path segments against a pattern's (costs.routes').
func segsMatch(pattern, segs []string) bool {
	for i, s := range pattern {
		if s == "**" {
			return true
		}
		if i >= len(segs) {
			return false
		}
		if ok, _ := path.Match(s, segs[i]); !ok {
			return false
		}
	}
	return len(segs) == len(pattern)
}
