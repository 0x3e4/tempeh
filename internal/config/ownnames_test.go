package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestOwnNames(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TEMPEH_ADMIN_TOKEN", "the-admin-token-of-this-one")
	f := filepath.Join(dir, "tempeh.yaml")
	os.WriteFile(f, []byte(`
hosts: [shop.example.com, "*.example.net"]
upstream: http://app.lan:3000
routes:
  api.example.org: {upstream: "https://10.20.0.5:8443"}
trusted_proxies: [192.0.2.0/24]
dashboard: {listen: "127.0.0.1:9000", hosts: [tempeh.example.com], auth: oidc, oidc: {issuer: "https://id.example.com", client_id: tempeh, client_secret: the-oidc-clients-own}}
cluster: {node: a, redis: {url: "redis://:pw-of-the-redis@redis.lan:6379"}}
notify: {urls: ["tgram://123456789:AAbbCCddEEffGGhh1122/42"]}
state: {bans_file: `+filepath.ToSlash(dir)+`/bans.json}
rule_hub: {host: "rules.example.edu:8443", inbox: true}
`), 0o644)
	c, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	o := c.OwnNames()
	for rule, want := range map[string][]string{
		`req.host == "shop.example.com"`:               {"example.com", "shop.example.com"},
		`req.host.endsWith("other.example.com")`:       {"example.com"},
		`req.host.matches("^(a|b)\\.example\\.com$")`:  {"example.com"},
		`req.host.matches("a[.]example[.]net")`:        {"example.net"},
		`# seen at API.EXAMPLE.ORG`:                    {"api.example.org", "example.org"},
		`req.headers["referer"] == "http://app.lan/x"`: {"app.lan"},
		`cidr("10.20.0.5/32").containsIP(req.ip)`:      {"10.20.0.5"},
		`cidr("192.0.2.128/25").containsIP(req.ip)`:    {"192.0.2.128/25"},
		`req.ip == ip("::ffff:192.0.2.9")`:             {"192.0.2.9"},
		`req.host == "rules.example.edu"`:              {"example.edu", "rules.example.edu"},
		`x == "the-admin-token-of-this-one"`:           {"a secret"},
		`x == "the-oidc-clients-own"`:                  {"a secret"},
		`x == "pw-of-the-redis"`:                       {"a secret"},
		`x == "AAbbCCddEEffGGhh1122"`:                  {"a secret"},
		`req.path == "/wp-login.php"`:                  nil,
		`req.host == "notexample.com"`:                 nil,
		`req.host == "example.common"`:                 nil,
		`cidr("0.0.0.0/0").containsIP(req.ip)`:         nil,
		`cidr("198.51.100.0/24").containsIP(req.ip)`:   nil,
		`cidr("127.0.0.1/32").containsIP(req.ip)`:      nil,
		`req.ua.contains("python-requests/2.31.0")`:    nil,
	} {
		if got := o.In(rule); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", rule, got, want)
		}
	}
	// A config of defaults names nobody.
	if o := Default().OwnNames(); len(o.Sites)+len(o.Hosts)+len(o.Nets)+len(o.Secrets) != 0 {
		t.Errorf("the defaults: %+v", o)
	}
}
