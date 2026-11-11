package main

import (
	"testing"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/logship"
)

// A reload says what it cannot take up, instead of saying nothing.
func TestRestartOnly(t *testing.T) {
	old, fresh := &config.Config{}, &config.Config{}
	if got := restartOnly(old, fresh); len(got) != 0 {
		t.Fatalf("nothing changed: %v", got)
	}
	fresh.Logging.Outputs = []logship.Output{{Name: "graylog", Type: "gelf", URL: "tcp://logs.example.net:12201"}}
	fresh.Admin.Listen = ":9000"
	got := restartOnly(old, fresh)
	if len(got) != 2 || got[0] != "logging (outputs, level, format)" || got[1] != "admin.listen" {
		t.Fatalf("%v", got)
	}
}

// Regression: every setting the edge, the admin API and the event log take
// at the start is named when a reload changes it, so a withdrawn proxy or
// an added redaction is not believed to be in effect.
func TestRestartOnlyStartupSettings(t *testing.T) {
	cases := map[string]func(c *config.Config){
		"trusted_proxies":     func(c *config.Config) { c.TrustedProxies = []string{"10.9.9.9"} },
		"ja4_header":          func(c *config.Config) { c.JA4Header = "X-JA4" },
		"geoip.header":        func(c *config.Config) { c.GeoIP.Header = "CF-IPCountry" },
		"auth.enabled":        func(c *config.Config) { c.Auth.Enabled = true },
		"metrics_auth":        func(c *config.Config) { c.Admin.MetricsAuth = true },
		"prometheus_top":      func(c *config.Config) { c.Stats.PrometheusTop = 10 },
		"redaction":           func(c *config.Config) { c.Events.Redact = []string{"x-assertion"} },
		"never_escalate":      func(c *config.Config) { c.Kernel.NeverEscalate = []string{"192.168.0.0/16"} },
		"fail_open":           func(c *config.Config) { c.FailOpen = true },
		"block_penalty":       func(c *config.Config) { c.State.BlockPenalty = 50 },
		"verify_crawlers":     func(c *config.Config) { c.VerifyCrawlers = true },
		"upstream":            func(c *config.Config) { c.Upstream = config.Upstreams{{URL: "http://app:8080"}} },
		"upstream_tls_verify": func(c *config.Config) { c.UpstreamTLSVerify = "off" },
		"buffer_body":         func(c *config.Config) { c.Limits.BufferBody = 1 },
		"max_inflight":        func(c *config.Config) { c.Limits.MaxInflightPerClient = 1 },
	}
	for name, change := range cases {
		fresh := &config.Config{}
		change(fresh)
		if got := restartOnly(&config.Config{}, fresh); len(got) == 0 {
			t.Errorf("%s: a reload changing it names nothing", name)
		}
	}
}
