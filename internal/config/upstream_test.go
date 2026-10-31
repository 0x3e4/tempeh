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
