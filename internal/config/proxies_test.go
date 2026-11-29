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

// proxy_proof reads its secrets, keeps its header out of the decisions,
// and refuses what would not prove anything.
func TestProxyProof(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	good := file("good", "0123456789abcdef0123456789abcdef\n\n  fedcba9876543210fedcba9876543210  \n")
	c, err := loadYAML(t, "trusted_proxies: [Cloudflare]\nproxy_proof: {CloudFlare: {header: X-Origin-Proof, secret_file: "+good+", require: true}}\n")
	if err != nil {
		t.Fatal(err)
	}
	p, ok := c.Proof("cloudflare")
	if !ok || p.Header != "x-origin-proof" || !p.Require || len(p.Secrets) != 2 || p.Secrets[1] != "fedcba9876543210fedcba9876543210" {
		t.Fatalf("%+v", p)
	}
	if !strings.Contains(strings.Join(c.Events.Redact, ","), "x-origin-proof") || len(c.NamedProxies()) != 1 {
		t.Fatalf("redact %v, named %v", c.Events.Redact, c.NamedProxies())
	}
	for body, want := range map[string]string{
		"proxy_proof: {fastly: {header: X-P, secret_file: " + good + "}}":                                   "not a proxy tempeh knows",
		"proxy_proof: {cloudflare: {header: X-P, secret_file: " + good + "}}":                               "not in trusted_proxies",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-Forwarded-For, secret_file: " + good + "}}": "carries something else",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-Tempeh-Proof, secret_file: " + good + "}}":  "carries something else",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: \"X P\", secret_file: " + good + "}}":        "not a header name",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-P}}":                                         "secret_file is missing",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-P, secret_file: " + file("short", "short") + "}}": "24 characters",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-P, secret_file: " + file("three", strings.Repeat(strings.Repeat("a", 30)+"\n", 3)) + "}}": "one or two",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-P, secret_file: " + filepath.Join(dir, "none") + "}}": "secret_file",
	} {
		if _, err := loadYAML(t, body+"\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
}

// Regression (review): a proof header the proxy cannot set, or one every
// browser sends, a name given twice, and forward auth with no address of
// its own proxy were taken.
func TestProxyProofRefusedShapes(t *testing.T) {
	good := filepath.Join(t.TempDir(), "good")
	os.WriteFile(good, []byte("0123456789abcdef0123456789abcdef"), 0o600)
	for body, want := range map[string]string{
		"proxy_proof: {cloudflare: {header: CF-Origin-Proof, secret_file: " + good + "}}": "carries something else",
		"proxy_proof: {cloudflare: {header: User-Agent, secret_file: " + good + "}}":      "carries something else",
		"proxy_proof: {cloudflare: {header: Sec-Fetch-Mode, secret_file: " + good + "}}":  "carries something else",
		"proxy_proof: {cloudflare: {header: X-P, secret_file: " + good + "}, Cloudflare: {header: X-Q, secret_file: " + good + "}}": "named twice",
	} {
		if _, err := loadYAML(t, "trusted_proxies: [cloudflare]\n"+body+"\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
	if _, err := loadYAML(t, "trusted_proxies: [cloudflare]\nauth: {enabled: true}\n"); err == nil || !strings.Contains(err.Error(), "does not count") {
		t.Errorf("auth with a named range only: %v", err)
	}
}
