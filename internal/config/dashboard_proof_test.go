package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// dashboard.proxy_proof: the header has a default, two secrets may be in
// use while one replaces the other, and what cannot work is refused at the
// start instead of leaving the dashboard open or shut.
func TestDashboardProof(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(body), 0o600)
		return filepath.ToSlash(p)
	}
	good := file("good", "0123456789abcdef0123456789abcdef\n\n fedcba9876543210fedcba9876543210 \r\n")
	c, err := loadYAML(t, "dashboard: {proxy_proof: {secret_file: "+good+"}}\n")
	if err != nil {
		t.Fatal(err)
	}
	p := c.Dashboard.ProxyProof
	if p.Header != "x-dashboard-proof" || !slices.Equal(p.Secrets, []string{"0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"}) {
		t.Fatalf("%+v", p)
	}
	if c, err = loadYAML(t, "dashboard: {proxy_proof: {header: X-My-Proof, secret_file: "+good+"}}\n"); err != nil || c.Dashboard.ProxyProof.Header != "x-my-proof" {
		t.Fatalf("a header of one's own: %v", err)
	}
	if c, err = loadYAML(t, "dashboard: {listen: \":9100\"}\n"); err != nil || c.Dashboard.ProxyProof.SecretFile != "" || c.Dashboard.ProxyProof.Header != "" {
		t.Fatalf("without a proof: %v", err)
	}
	for body, want := range map[string]string{
		"{proxy_proof: {header: X-P}}":                                                                                                             "secret_file is missing",
		"{proxy_proof: {secret_file: " + file("empty", "\n") + "}}":                                                                                "one or two",
		"{proxy_proof: {secret_file: " + file("short", "short") + "}}":                                                                             "24 characters",
		"{proxy_proof: {secret_file: " + filepath.ToSlash(filepath.Join(dir, "no")) + "}}":                                                         "dashboard.proxy_proof.secret_file",
		"{proxy_proof: {header: Cookie, secret_file: " + good + "}}":                                                                               "carries something else",
		"{proxy_proof: {header: X_P, secret_file: " + good + "}}":                                                                                  "not a header name",
		"{user_header: X-User, proxy_proof: {header: x-user, secret_file: " + good + "}}":                                                          "names the user",
		"{groups_header: X-Gr, proxy_proof: {header: x-gr, secret_file: " + good + "}}":                                                            "names the user or the groups",
		"{auth: oidc, hosts: [t.example.com], oidc: {issuer: \"https://id.example.com\", client_id: t}, proxy_proof: {secret_file: " + good + "}}": "auth: proxy",
		"{proxy_proof: {header: x-origin-proof, secret_file: " + good + "}}\ntrusted_proxies: [cloudflare]\nproxy_proof: {cloudflare: {header: X-Origin-Proof, secret_file: " + good + "}}":      "proxy_proof.cloudflare's already",
		"{proxy_proof: {header: X-Who, secret_file: " + good + "}}\ntrusted_proxies: [fastly]\nproxy_proof: {fastly: {header: X-Origin-Proof, client_header: x-who, secret_file: " + good + "}}": "proxy_proof.fastly's already",
	} {
		if _, err := loadYAML(t, "dashboard: "+body+"\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
}
