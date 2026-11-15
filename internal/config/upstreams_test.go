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
	if err != nil || !slices.Equal(c.Upstream, Upstreams{{URL: "http://127.0.0.1:8081", Weight: 1}}) || c.UpstreamFailTimeout.String() != "10s" {
		t.Fatalf("one: %v %v", c.Upstream, err)
	}
	c, err = load("upstream: [https://10.0.0.1:443, https://10.0.0.2:443]\nupstream_fail_timeout: 30s\nupstream_sni_from_host: true\n" +
		"routes:\n  shop.example.com:\n    upstream:\n      - http://a.internal:8080/app\n      - http://b.internal:8080/app/\n")
	if err != nil || len(c.Upstream) != 2 || c.UpstreamFailTimeout.String() != "30s" || len(c.Routes["shop.example.com"][0].Upstream) != 2 {
		t.Fatalf("several: %v %v %v", c.Upstream, c.Routes, err)
	}
	t.Setenv("TEMPEH_UPSTREAM", "http://a:80, http://b:80")
	if c, err = load(""); err != nil || !slices.Equal(c.Upstream, Upstreams{{URL: "http://a:80", Weight: 1}, {URL: "http://b:80", Weight: 1}}) {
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

// An address takes a weight and backup; a health check takes defaults.
func TestUpstreamWeightsAndHealth(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "tempeh.yaml")
		if err := os.WriteFile(f, []byte(yaml), 0o644); err != nil {
			t.Fatal(err)
		}
		return Load(f)
	}
	c, err := load(`upstream:
  - {url: "http://a:80", weight: 3}
  - http://b:80
  - {url: "http://c:80", backup: true}
upstream_health: {path: /healthz}
routes:
  shop.example.com:
    upstream: [http://s1:80, http://s2:80]
    health: {path: /ping, port: 8082, status: [200], interval: 10s, timeout: 3s, fall: 2, rise: 1}
`)
	if err != nil {
		t.Fatal(err)
	}
	want := Upstreams{{URL: "http://a:80", Weight: 3}, {URL: "http://b:80", Weight: 1}, {URL: "http://c:80", Weight: 1, Backup: true}}
	if !slices.Equal(c.Upstream, want) {
		t.Fatalf("addresses %+v", c.Upstream)
	}
	if h := c.UpstreamHealth; h.Interval.String() != "5s" || h.Timeout.String() != "2s" || h.Fall != 3 || h.Rise != 2 {
		t.Fatalf("health defaults %+v", h)
	}
	if h := c.Routes["shop.example.com"][0].Health; h.Port != 8082 || h.Fall != 2 || h.Rise != 1 || h.Timeout.String() != "3s" {
		t.Fatalf("route health %+v", h)
	}
	for _, bad := range []string{
		"upstream: [{url: http://a, weight: 101}]\n",
		"upstream: [{url: http://a, weight: -1}]\n",
		"upstream: [{url: http://a, backup: true}]\n", // nothing but backups
		"upstream: [{url: http://a, wieght: 2}]\n",    // a typo
		"upstream_health: {path: healthz}\n",
		"upstream_health: {interval: 5s}\n", // no path
		"upstream_health: {path: /h, interval: 500ms}\n",
		"upstream_health: {path: /h, interval: 2s, timeout: 3s}\n",
		"upstream_health: {path: /h, fall: 11}\n",
		"upstream_health: {path: /h, port: 70000}\n",
		"upstream_health: {path: /h, status: [99]}\n",
		"upstream: https://a\nupstream_sni_from_host: true\nupstream_health: {path: /h}\n", // needs a host to ask for
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// state.offender_bans: on by default, checked when on, any values when off.
func TestOffenderBans(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "tempeh.yaml")
		if err := os.WriteFile(f, []byte(yaml), 0o644); err != nil {
			t.Fatal(err)
		}
		return Load(f)
	}
	c, err := load("")
	if ob := c.State.OffenderBans; err != nil || ob.Penalty != 300 || ob.First.String() != "10m0s" || ob.Max.String() != "24h0m0s" || ob.Forget.String() != "168h0m0s" {
		t.Fatalf("defaults %+v %v", c.State.OffenderBans, err)
	}
	if _, err := load("state: {offender_bans: {penalty: 0, first: 1s}}\n"); err != nil {
		t.Fatalf("off: %v", err)
	}
	for _, bad := range []string{
		"state: {offender_bans: {penalty: -1}}\n",
		"state: {offender_bans: {first: 30s}}\n",
		"state: {offender_bans: {first: 2h, max: 1h}}\n",
		"state: {offender_bans: {max: 721h}}\n",
		"state: {offender_bans: {forget: 30m}}\n",
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLabyrinthConfig(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "tempeh.yaml")
		if err := os.WriteFile(f, []byte(yaml), 0o644); err != nil {
			t.Fatal(err)
		}
		return Load(f)
	}
	if c, err := load(""); err != nil || c.Labyrinth.Delay.String() != "2s" || c.Labyrinth.Links != 6 || c.Labyrinth.Corpus != "" {
		t.Fatalf("defaults %+v %v", c.Labyrinth, err)
	}
	for _, bad := range []string{"labyrinth: {delay: 31s}\n", "labyrinth: {delay: -1s}\n", "labyrinth: {links: 0}\n", "labyrinth: {links: 21}\n"} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPrivacyConfig(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "tempeh.yaml")
		if err := os.WriteFile(f, []byte(yaml), 0o644); err != nil {
			t.Fatal(err)
		}
		return Load(f)
	}
	if c, err := load(""); err != nil || c.Privacy.Addresses != "keep" {
		t.Fatalf("default %+v %v", c.Privacy, err)
	}
	if c, err := load("privacy: {addresses: pseudonymize}\n"); err != nil || c.Privacy.Addresses != "pseudonymize" {
		t.Fatalf("pseudonymize %+v %v", c.Privacy, err)
	}
	if _, err := load("privacy: {addresses: truncate}\n"); err == nil {
		t.Error("truncate accepted")
	}
}
