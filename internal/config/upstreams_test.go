package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// upstream takes one URL or a list, and a route the same.
func TestUpstreams(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "tempeh.yaml")
		if err := os.WriteFile(f, []byte(yaml), 0o644); err != nil {
			t.Fatal(err)
		}
		return Load(f)
	}
	c, err := load("upstream: http://127.0.0.1:8081\n")
	if err != nil || !slices.Equal(c.Upstream, Upstreams{"http://127.0.0.1:8081"}) || c.UpstreamFailTimeout.String() != "10s" {
		t.Fatalf("one: %v %v", c.Upstream, err)
	}
	c, err = load("upstream: [https://10.0.0.1:443, https://10.0.0.2:443]\nupstream_fail_timeout: 30s\nupstream_sni_from_host: true\n" +
		"routes:\n  shop.example.com:\n    upstream:\n      - http://a.internal:8080/app\n      - http://b.internal:8080/app/\n")
	if err != nil || len(c.Upstream) != 2 || c.UpstreamFailTimeout.String() != "30s" || len(c.Routes["shop.example.com"].Upstream) != 2 {
		t.Fatalf("several: %v %v %v", c.Upstream, c.Routes, err)
	}
	t.Setenv("TEMPEH_UPSTREAM", "http://a:80, http://b:80")
	if c, err = load(""); err != nil || !slices.Equal(c.Upstream, Upstreams{"http://a:80", "http://b:80"}) {
		t.Fatalf("env: %v %v", c.Upstream, err)
	}
	t.Setenv("TEMPEH_UPSTREAM", "")
	for _, bad := range []string{
		"upstream: []\n",
		"upstream: [http://a:80, ftp://b]\n",
		"upstream: [http://a:80, http://A:80]\n",         // the same address twice
		"upstream: [http://a:80/one, http://b:80/two]\n", // paths differ
		"upstream: [https://a, http://b]\nupstream_sni_from_host: true\n",
		"upstream_fail_timeout: 100ms\n",
		"upstream: {url: http://a}\n",
		"routes:\n  x.example.com:\n    upstream: [http://a:80, http://b:80/other]\n",
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
