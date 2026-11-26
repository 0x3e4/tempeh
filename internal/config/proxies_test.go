package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadYAML(t *testing.T, body string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte("upstream: http://127.0.0.1:9\n"+body), 0o644); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

// trusted_proxies takes a proxy by name; each address is named for the
// proxy it belongs to, and a name tempeh does not know is refused.
func TestNamedProxies(t *testing.T) {
	c, err := loadYAML(t, "trusted_proxies: [Cloudflare, 10.0.0.0/8, \"104.16.0.0/16\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{
		"104.16.1.1":         "cloudflare", // given as an address too: the name wins
		"172.64.3.4":         "cloudflare",
		"2606:4700::1":       "cloudflare",
		"::ffff:162.158.0.1": "cloudflare",
		"10.1.2.3":           "trusted",
		"198.51.100.1":       "",
	} {
		a := netip.MustParseAddr(addr)
		if got := c.Proxy(a); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
		if c.Trusted(a) != (want != "") {
			t.Errorf("%s: trusted %v", addr, c.Trusted(a))
		}
	}
	if _, err := loadYAML(t, "trusted_proxies: [fastly]\n"); err == nil || !strings.Contains(err.Error(), "cloudflare") {
		t.Errorf("an unknown name: %v", err)
	}
	for _, r := range namedProxies["cloudflare"] {
		if _, err := netip.ParsePrefix(r); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
}

// origin_lock takes host patterns and needs the proxies its hosts are
// reached through.
func TestOriginLockConfig(t *testing.T) {
	c, err := loadYAML(t, "trusted_proxies: [cloudflare]\nhosts: [shop.example.com, \"*.example.net\"]\norigin_lock: [Shop.Example.com, \"*.example.net\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"shop.example.com": true, "a.example.net": true, "example.org": false} {
		if got := HostMatches(c.LockedHosts(), host); got != want {
			t.Errorf("%s: %v", host, got)
		}
	}
	if _, err := loadYAML(t, "origin_lock: [shop.example.com]\n"); err == nil || !strings.Contains(err.Error(), "trusted_proxies") {
		t.Errorf("without trusted_proxies: %v", err)
	}
	if _, err := loadYAML(t, "trusted_proxies: [cloudflare]\nhosts: [a.example.com]\norigin_lock: [\"shop example\"]\n"); err == nil {
		t.Error("not a host taken")
	}
	// With any name served, a lock on some is no lock: hosts, or "*".
	if _, err := loadYAML(t, "trusted_proxies: [cloudflare]\norigin_lock: [shop.example.com]\n"); err == nil || !strings.Contains(err.Error(), "hosts") {
		t.Errorf("without hosts: %v", err)
	}
	all, err := loadYAML(t, "trusted_proxies: [cloudflare]\norigin_lock: [\"*\"]\n")
	if err != nil || !all.LocksAll() {
		t.Errorf("every host: %v", err)
	}
}

// The PROXY protocol is taken from an address given in trusted_proxies
// only: Cloudflare's ranges vouch for Cloudflare, not for the client.
func TestProxyProtocolPeer(t *testing.T) {
	c, err := loadYAML(t, "trusted_proxies: [cloudflare, 10.0.0.0/8]\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.ProxyProtocolPeer(netip.MustParseAddr("10.1.1.1")) || c.ProxyProtocolPeer(netip.MustParseAddr("104.16.0.1")) {
		t.Error("PROXY protocol trust")
	}
}
