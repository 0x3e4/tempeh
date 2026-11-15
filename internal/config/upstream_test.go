package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpstreamSNIFromHost(t *testing.T) {
	cases := map[string]bool{
		`{upstream: "https://172.30.0.10:443", upstream_sni_from_host: true}`: true,
		`{upstream: "HTTPS://nginx", upstream_sni_from_host: true}`:           true,
		`{upstream: "http://nginx:8081", upstream_sni_from_host: true}`:       false, // no handshake to name the site in
		`{upstream: "http://nginx:8081"}`:                                     true,
	}
	for yaml, ok := range cases {
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(yaml), 0o644)
		if _, err := Load(f); (err == nil) != ok {
			t.Errorf("%s: err %v", yaml, err)
		}
	}
}

func TestUpstreamTLSVerify(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(yaml), 0o644)
		return Load(f)
	}
	c, err := load("{}")
	if err != nil || c.UpstreamTLSVerify != TLSVerifyFull {
		t.Fatalf("default: %v %v", c, err)
	}
	if _, err := load("{upstream_tls_verify: expired}"); err == nil {
		t.Error("an unknown value passed")
	}
	t.Setenv("TEMPEH_UPSTREAM_TLS_VERIFY", "ignore_expiry")
	if c, err = load("{upstream_tls_verify: full}"); err != nil || c.UpstreamTLSVerify != TLSVerifyIgnoreExpiry {
		t.Errorf("the environment did not win: %v %v", c, err)
	}
	t.Setenv("TEMPEH_UPSTREAM_TLS_VERIFY", "no")
	if _, err = load("{}"); err == nil {
		t.Error("an unknown value from the environment passed")
	}
}

func TestRoutes(t *testing.T) {
	cases := map[string]bool{
		`{routes: {app.example.com: {upstream: "https://app.vendor.example"}}}`:                           true,
		`{routes: {"*.example.com": {upstream: "http://10.0.0.5:8080", host: upstream}}}`:                 true,
		`{routes: {app.example.com: {upstream: "https://10.0.0.5", sni_from_host: true}}}`:                true,
		`{routes: {app.example.com: {upstream: "https://10.0.0.5", tls_verify: off}}}`:                    true,
		`{routes: {app.example.com: {upstream: "http://10.0.0.5", sni_from_host: true}}}`:                 false,
		`{routes: {app.example.com: {upstream: "https://10.0.0.5", tls_verify: never}}}`:                  false,
		`{routes: {app.example.com: {upstream: "ftp://10.0.0.5"}}}`:                                       false,
		`{routes: {app.example.com: {upstream: "10.0.0.5:8080"}}}`:                                        false,
		`{routes: {app.example.com: {}}}`:                                                                 false,
		`{routes: {"exa*.com": {upstream: "http://10.0.0.5"}}}`:                                           false,
		`{routes: {"app.example.com:8443": {upstream: "http://10.0.0.5"}}}`:                               false,
		`{routes: {"https://app.example.com": {upstream: "http://10.0.0.5"}}}`:                            false,
		`{routes: {app.example.com: {upstream: "http://10.0.0.5", typo: 1}}}`:                             false,
		`{routes: {App.Example.com: {upstream: "http://a"}, "app.example.com.": {upstream: "http://b"}}}`: false,
	}
	for yaml, ok := range cases {
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(yaml), 0o644)
		if _, err := Load(f); (err == nil) != ok {
			t.Errorf("%s: err %v", yaml, err)
		}
	}
	// Keys are normalized, and tls_verify is inherited.
	f := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(f, []byte(`{upstream_tls_verify: ignore_expiry, routes: {"App.Example.com.": {upstream: "https://a"}}}`), 0o644)
	c, err := Load(f)
	if err != nil || c.Routes["app.example.com"][0].TLSVerify != TLSVerifyIgnoreExpiry {
		t.Errorf("%+v %v", c, err)
	}
}
