package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/cdnlist"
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
	c, err := loadYAML(t, "trusted_proxies: [Cloudflare, CloudFront, fastly, 10.0.0.0/8, \"104.16.0.0/16\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{
		"104.16.1.1":         "cloudflare", // given as an address too: the name wins
		"172.64.3.4":         "cloudflare",
		"2606:4700::1":       "cloudflare",
		"::ffff:162.158.0.1": "cloudflare",
		"15.158.1.2":         "cloudfront",
		"151.101.1.1":        "fastly",
		"2a04:4e42::1":       "fastly",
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
	if _, err := loadYAML(t, "trusted_proxies: [akamai]\n"); err == nil || !strings.Contains(err.Error(), "cloudflare, cloudfront, fastly") {
		t.Errorf("an unknown name: %v", err)
	}
}

// A CDN taken at its word names any client for each of its customers: by name
// without a required proof, and by its addresses, which have none.
func TestUnprovenProxies(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte(strings.Repeat("5e", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	proof := func(name, require string) string {
		return name + ": {header: X-Proof, client_header: X-Client, secret_file: '" + filepath.ToSlash(secret) + "', require: " + require + "}"
	}
	for body, want := range map[string]string{
		"": "",
		"trusted_proxies: [10.0.0.0/8, 'fd00::/8', 127.0.0.1, 198.51.100.7]":                                 "", // your own
		"trusted_proxies: [cloudflare]":                                                                      "cloudflare",
		"trusted_proxies: [cloudflare]\nproxy_proof: {" + proof("cloudflare", "false") + "}":                 "cloudflare",
		"trusted_proxies: [Cloudflare]\nproxy_proof: {" + proof("Cloudflare", "true") + "}":                  "",
		"trusted_proxies: [fastly, cloudflare]\nproxy_proof: {" + proof("cloudflare", "true") + "}":          "fastly",
		"trusted_proxies: [fastly, cloudflare]":                                                              "cloudflare fastly",
		"trusted_proxies: ['104.16.0.0/13']":                                                                 "cloudflare",
		"trusted_proxies: [104.16.0.1]":                                                                      "cloudflare",
		"trusted_proxies: ['2606:4700::/32']":                                                                "cloudflare",
		"trusted_proxies: [cloudflare, '104.16.0.0/13']\nproxy_proof: {" + proof("cloudflare", "true") + "}": "", // the name wins
		"trusted_proxies: ['0.0.0.0/0', cloudflare]\nproxy_proof: {" + proof("cloudflare", "true") + "}":     "bunny cloudfront fastly",
	} {
		c, err := loadYAML(t, body+"\n")
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if got := strings.Join(c.UnprovenProxies(), " "); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

// The built-in lists, as scripts/cdnranges.go writes them: public masked
// ranges, IPv4 and IPv6 each, and no address two proxies share (it would
// be taken as either's, with either's proof).
func TestNamedProxyLists(t *testing.T) {
	seen := map[string][]netip.Prefix{}
	for name, ranges := range namedProxies {
		v4, v6 := 0, 0
		for _, r := range ranges {
			p, err := netip.ParsePrefix(r)
			switch {
			case err != nil:
				t.Errorf("%s %s: %v", name, r, err)
				continue
			case p != p.Masked(), !p.Addr().IsGlobalUnicast(), p.Addr().IsPrivate(), p.Addr().Is4() && p.Bits() < 12, p.Addr().Is6() && p.Bits() < 24:
				t.Errorf("%s %s: not a CDN's range", name, r)
			}
			if p.Addr().Is4() {
				v4++
			} else {
				v6++
			}
			for other, ps := range seen {
				for _, q := range ps {
					if q.Overlaps(p) {
						t.Errorf("%s %s overlaps %s %s", name, p, other, q)
					}
				}
			}
		}
		if v4 < 3 || v6 < 1 {
			t.Errorf("%s: %d IPv4 and %d IPv6 ranges", name, v4, v6)
		}
		for _, r := range ranges {
			if p, err := netip.ParsePrefix(r); err == nil {
				seen[name] = append(seen[name], p)
			}
		}
	}
	// Each is a list cdnlist reads, refreshes and takes as it is built in.
	if len(namedProxies) != len(cdnlist.Sources) {
		t.Errorf("%d named proxies, %d sources", len(namedProxies), len(cdnlist.Sources))
	}
	for _, s := range cdnlist.Sources {
		if _, err := cdnlist.Check(namedProxies[s.Name], s.Min); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
	}
	if o := cdnlist.Overlap(BuiltInRanges()); o != "" {
		t.Error(o)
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
		"proxy_proof: {akamai: {header: X-P, secret_file: " + good + "}}":                                                                                              "not a proxy tempeh knows",
		"proxy_proof: {cloudflare: {header: X-P, secret_file: " + good + "}}":                                                                                          "not in trusted_proxies",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-Forwarded-For, secret_file: " + good + "}}":                                               "carries something else",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-Tempeh-Proof, secret_file: " + good + "}}":                                                "carries something else",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: \"X P\", secret_file: " + good + "}}":                                                       "not a header name",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-" + strings.Repeat("p", 127) + ", secret_file: " + good + "}}":                            "at most 128 characters",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-P}}":                                                                                      "secret_file is missing",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-P, secret_file: " + file("short", "short") + "}}":                                         "24 characters",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-P, secret_file: " + file("three", strings.Repeat(strings.Repeat("a", 30)+"\n", 3)) + "}}": "one or two",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-P, secret_file: " + filepath.Join(dir, "none") + "}}":                                     "secret_file",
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
		"proxy_proof: {cloudflare: {header: CF-Origin-Proof, secret_file: " + good + "}}":                                           "carries something else",
		"proxy_proof: {cloudflare: {header: User-Agent, secret_file: " + good + "}}":                                                "carries something else",
		"proxy_proof: {cloudflare: {header: Sec-Fetch-Mode, secret_file: " + good + "}}":                                            "carries something else",
		"proxy_proof: {cloudflare: {header: X-P, secret_file: " + good + "}, Cloudflare: {header: X-Q, secret_file: " + good + "}}": "named twice",
	} {
		if _, err := loadYAML(t, "trusted_proxies: [cloudflare]\n"+body+"\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
	if _, err := loadYAML(t, "trusted_proxies: [cloudflare]\nauth: {enabled: true}\n"); err == nil || !strings.Contains(err.Error(), "does not count") {
		t.Errorf("auth with a named range only: %v", err)
	}
	// Each CDN's own headers are refused, whichever proxy the proof is for.
	for _, h := range []string{"CloudFront-Proof", "X-Amz-Proof", "X-Edge-Proof", "Fastly-Proof", "CDN-Proof"} {
		body := "trusted_proxies: [fastly, cloudfront]\nproxy_proof: {fastly: {header: " + h + ", secret_file: " + good + ", client_header: X-Client-Address}}\n"
		if _, err := loadYAML(t, body); err == nil || !strings.Contains(err.Error(), "carries something else") {
			t.Errorf("%s: %v", h, err)
		}
	}
	_, err := loadYAML(t, "trusted_proxies: [fastly, cloudfront]\nproxy_proof: {fastly: {header: X-Origin-Proof, secret_file: "+good+", client_header: X-Client-Address}, cloudfront: {header: X-Edge-Origin, secret_file: "+good+"}}\n")
	if err == nil || !strings.Contains(err.Error(), "cloudfront.header") {
		t.Errorf("cloudfront with x-edge-: %v", err)
	}
	c, err := loadYAML(t, "trusted_proxies: [fastly, cloudfront]\nproxy_proof: {fastly: {header: X-Origin-Proof, secret_file: "+good+", client_header: X-Client-Address}, cloudfront: {header: X-Cdn-Proof, secret_file: "+good+"}}\n")
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := c.Proof("fastly"); !ok || p.Header != "x-origin-proof" || p.ClientHeader != "x-client-address" {
		t.Errorf("fastly: %+v", p)
	}
	if p, ok := c.Proof("cloudfront"); !ok || p.Header != "x-cdn-proof" || len(c.NamedProxies()) != 2 {
		t.Errorf("cloudfront: %+v %v", p, c.NamedProxies())
	}
}

// client_header names the header a CDN sets to the visitor's address:
// Fastly needs one, as it passes on what a visitor writes in
// X-Forwarded-For over plain HTTP; one that carries a list or something
// else is refused.
func TestProxyProofClientHeader(t *testing.T) {
	good := filepath.Join(t.TempDir(), "good")
	os.WriteFile(good, []byte("0123456789abcdef0123456789abcdef"), 0o600)
	proof := func(name, client string) string {
		return "trusted_proxies: [" + name + "]\nproxy_proof: {" + name + ": {header: X-Origin-Proof, secret_file: " + good + client + "}}\n"
	}
	for body, want := range map[string]string{
		proof("fastly", ""): "client_header is missing",
		proof("fastly", ", client_header: X-Forwarded-For"):                                                               "carries something else",
		proof("fastly", ", client_header: X-Origin-Proof"):                                                                "carries something else",
		proof("fastly", ", client_header: Cookie"):                                                                        "carries something else",
		proof("cloudfront", ", client_header: CloudFront-Viewer-Address"):                                                 "with its port",
		proof("fastly", ", client_header: X_Client_Address"):                                                              "never",
		"trusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X_Origin_Proof, secret_file: " + good + "}}\n": "never",
		proof("fastly", ", client_header: X-Tempeh-Client"):                                                               "carries something else",
		proof("cloudflare", ", client_header: \"X Y\""):                                                                   "not a header name",
		"trusted_proxies: [cloudflare]\ngeoip: {header: CF-IPCountry}\n" +
			"proxy_proof: {cloudflare: {header: X-P, secret_file: " + good + ", client_header: CF-IPCountry}}\n": "carries something else",
	} {
		if _, err := loadYAML(t, body); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
	c, err := loadYAML(t, proof("cloudflare", ", client_header: CF-Connecting-IP"))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := c.Proof("cloudflare"); p.ClientHeader != "cf-connecting-ip" {
		t.Errorf("%+v", p)
	}
	if c, err := loadYAML(t, proof("cloudflare", "")); err != nil {
		t.Fatal(err)
	} else if p, _ := c.Proof("cloudflare"); p.ClientHeader != "" {
		t.Errorf("none: %+v", p)
	}
}

// proxy_lists refreshes the ranges of a named proxy whose proof is
// required, and only of one.
func TestProxyLists(t *testing.T) {
	good := filepath.Join(t.TempDir(), "good")
	os.WriteFile(good, []byte("0123456789abcdef0123456789abcdef"), 0o600)
	c, err := loadYAML(t, "trusted_proxies: [cloudflare, bunny, fastly, 10.0.0.1]\nproxy_proof: {bunny: {header: X-Origin-Proof, secret_file: "+good+", require: true}, cloudflare: {header: X-Origin-Proof, secret_file: "+good+"}}\n")
	if err != nil {
		t.Fatal(err)
	}
	if r := c.RefreshedProxies(); !slices.Equal(r, []string{"bunny"}) {
		t.Errorf("RefreshedProxies = %v, want [bunny]", r)
	}
	if c.ProxyLists.Refresh != 24*time.Hour || c.ProxyLists.Cache != "" {
		t.Errorf("proxy_lists default %+v", c.ProxyLists)
	}
	if n := c.Proxy(netip.MustParseAddr("23.251.127.2")); n != "bunny" {
		t.Errorf("Proxy(a Bunny address) = %q", n)
	}
	if _, err := loadYAML(t, "proxy_lists: {refresh: 30m}\n"); err == nil || !strings.Contains(err.Error(), "at least 1h") {
		t.Errorf("refresh 30m: %v", err)
	}
	c, err = loadYAML(t, "proxy_lists: {refresh: 6h, cache: /data/cdn.json}\n")
	if err != nil || c.ProxyLists.Refresh != 6*time.Hour || c.ProxyLists.Cache != "/data/cdn.json" || c.RefreshedProxies() != nil {
		t.Errorf("proxy_lists %+v, %v", c.ProxyLists, err)
	}
}
