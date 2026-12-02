package config

import (
	"strings"
	"testing"
	"time"
)

func TestCacheFor(t *testing.T) {
	c, err := loadYAML(t, `cache:
  hosts: [www.example.com, "*.example.org"]
  stale_if_error: 10m
  rules:
    - {host: shop.example.org, path: /cart/**, bypass: true}
    - {path: /assets/**, ttl: 24h, ignore_cookies: true}
    - {path: "/*.css", ttl: 1h}
`)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host, path string
		on         bool
		ttl        time.Duration
		cookies    bool
	}{
		{"www.example.com", "/", true, 0, false},
		{"www.example.com", "/assets/app.js", true, 24 * time.Hour, true},
		{"www.example.com", "/site.css", true, time.Hour, false},
		{"www.example.com", "/a/site.css", true, 0, false},
		{"shop.example.org", "/cart/1", false, 0, false},
		{"blog.example.org", "/cart/1", true, 0, false},
		{"other.example.com", "/assets/app.js", false, 0, false},
	}
	for _, tc := range cases {
		p, on := c.CacheFor(tc.host, tc.path)
		if on != tc.on || p.TTL != tc.ttl || p.IgnoreCookies != tc.cookies {
			t.Errorf("%s%s: %v %+v", tc.host, tc.path, on, p)
		}
		if on && p.StaleIfError != 10*time.Minute {
			t.Errorf("%s%s: stale_if_error %v", tc.host, tc.path, p.StaleIfError)
		}
	}
	if c.Cache.MaxMB != 256 || c.Cache.MaxObjectMB != 8 {
		t.Errorf("defaults %+v", c.Cache)
	}

	c, _ = loadYAML(t, "")
	if _, on := c.CacheFor("www.example.com", "/"); on {
		t.Error("on by default")
	}
	c, _ = loadYAML(t, "cache: {hosts: [\"*\"]}\n")
	if p, on := c.CacheFor("any.example.net", "/"); !on || p.StaleIfError != time.Hour {
		t.Errorf("*: %v %+v", on, p)
	}
	c, _ = loadYAML(t, "cache: {hosts: [\"*\"], stale_if_error: 0s}\n")
	if p, _ := c.CacheFor("any.example.net", "/"); p.StaleIfError != 0 {
		t.Errorf("stale_if_error 0: %v", p.StaleIfError)
	}
}

func TestCacheConfigErrors(t *testing.T) {
	for yaml, want := range map[string]string{
		"cache: {hosts: [\"bad host\"]}\n":                       "cache.hosts",
		"cache: {max_mb: 10, max_object_mb: 20}\n":               "max_object_mb",
		"cache: {rules: [{path: assets}]}\n":                     "must start with /",
		"cache: {rules: [{path: /a/**/b, ttl: 1h}]}\n":           "** only at the end",
		"cache: {rules: [{path: /a}]}\n":                         "a ttl, ignore_cookies or bypass",
		"cache: {rules: [{path: /a, bypass: true, ttl: 1h}]}\n":  "bypass keeps nothing",
		"cache: {rules: [{path: /a, ttl: -1h}]}\n":               "ttl",
		"cache: {stale_if_error: 200h}\n":                        "stale_if_error",
		"cache: {rules: [{host: \"a b\", path: /a, ttl: 1h}]}\n": "host",
	} {
		if _, err := loadYAML(t, yaml); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", yaml, err, want)
		}
	}
}

func TestRoomHostsTwice(t *testing.T) {
	if _, err := loadYAML(t, "waiting_room:\n  hosts:\n    Shop.example.com: {active: 5}\n    shop.example.com: {active: 6}\n"); err == nil || !strings.Contains(err.Error(), "same host") {
		t.Errorf("two spellings of one host: %v", err)
	}
}
