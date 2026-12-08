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

// upstream_post_quantum and a route's or backend's post_quantum: prefer by
// default, require only over https, inherited where a route says nothing;
// tls.require_post_quantum takes names, *.domains and "*".
func TestPostQuantum(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(yaml), 0o644)
		return Load(f)
	}
	c, err := load("{}")
	if err != nil || c.UpstreamPostQuantum != PostQuantumPrefer || len(c.TLS.RequirePostQuantum) != 0 {
		t.Fatalf("default: %v", err)
	}
	for _, c := range []struct {
		yaml string
		ok   bool
	}{
		{`{upstream_post_quantum: always}`, false},
		{`{upstream: "http://app", upstream_post_quantum: require}`, false},
		{`{upstream: "https://app", upstream_post_quantum: require}`, true},
		{`{routes: {a.example.com: {upstream: "http://a", post_quantum: require}}}`, false},
		{`{routes: {a.example.com: {upstream: "https://a", post_quantum: maybe}}}`, false},
		{`{backends: {api: {upstream: "http://a", post_quantum: require}}}`, false},
		{`{backends: {api: {upstream: "https://a"}}, routes: {a.example.com: {backend: api, post_quantum: require}}}`, false},
		{`{upstream: "https://app", upstream_post_quantum: require, routes: {a.example.com: {upstream: "http://a"}}}`, false},
		{`{upstream: "https://app", upstream_post_quantum: require, routes: {a.example.com: {upstream: "http://a", post_quantum: prefer}}}`, true},
		{`{listen: {https: ":8443"}, tls: {self_signed: true, require_post_quantum: ["not a name!"]}}`, false},
		{`{listen: {https: ":8443"}, tls: {self_signed: true, require_post_quantum: ["192.0.2.1"]}}`, false},
		{`{tls: {require_post_quantum: [a.example.com]}}`, false}, // no listen.https
	} {
		if _, err := load(c.yaml); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.yaml, err)
		}
	}
	c, err = load(`{upstream: "https://app", upstream_post_quantum: require, backends: {api: {upstream: "https://b"}},
routes: {a.example.com: {upstream: "https://a"}, b.example.com: {upstream: "https://c", post_quantum: prefer}},
listen: {https: ":8443"}, tls: {self_signed: true, require_post_quantum: ["Secure.Example.com.", "*.bank.example", " * "]}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Backends["api"].PostQuantum != PostQuantumRequire || c.Routes["a.example.com"][0].PostQuantum != PostQuantumRequire ||
		c.Routes["b.example.com"][0].PostQuantum != PostQuantumPrefer {
		t.Errorf("inherited: %+v %+v", c.Backends, c.Routes)
	}
	if got := c.TLS.RequirePostQuantum; len(got) != 3 || got[0] != "secure.example.com" || got[1] != "*.bank.example" || got[2] != "*" {
		t.Errorf("names %q", got)
	}
	// A route the dashboard adds takes the default it is given.
	if _, _, err := CheckRoute("x.example.com", Route{Upstream: Upstreams{{URL: "http://x"}}}, TLSVerifyFull, PostQuantumRequire); err == nil {
		t.Error("an http route added under require")
	}
	if _, r, err := CheckRoute("x.example.com", Route{Upstream: Upstreams{{URL: "https://x"}}}, TLSVerifyFull, PostQuantumRequire); err != nil || r.PostQuantum != PostQuantumRequire {
		t.Errorf("added route: %+v %v", r, err)
	}
}
