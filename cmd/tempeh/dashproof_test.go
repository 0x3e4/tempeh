package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/config"
)

// A reload that turns dashboard.proxy_proof on or off says so.
func TestLogDashboardProof(t *testing.T) {
	conf := func(auth, header string) *config.Config {
		c := &config.Config{}
		c.Dashboard.Listen, c.Dashboard.Auth = ":9100", auth
		if header != "" {
			c.Dashboard.ProxyProof = config.DashboardProof{Header: header, SecretFile: "s"}
		}
		return c
	}
	for name, c := range map[string]struct {
		oidc       bool
		old, fresh *config.Config
		want       string
	}{
		"off":       {false, conf("proxy", "x-p"), conf("proxy", ""), "level=WARN msg=\"the dashboard runs without"},
		"on":        {false, conf("proxy", ""), conf("proxy", "x-p"), "level=INFO msg=\"the dashboard asks"},
		"renamed":   {false, conf("proxy", "x-p"), conf("proxy", "x-q"), "header=x-q"},
		"unchanged": {false, conf("proxy", "x-p"), conf("proxy", "x-p"), ""},
		"none":      {false, conf("proxy", ""), conf("proxy", ""), ""},
		"oidc":      {false, conf("proxy", "x-p"), conf("oidc", ""), ""}, // shut until the restart, which the reload names
		"back":      {false, conf("oidc", ""), conf("proxy", ""), "level=WARN"},
		"back, on":  {false, conf("oidc", ""), conf("proxy", "x-p"), "level=INFO"},
		"runs oidc": {true, conf("oidc", ""), conf("proxy", ""), ""}, // sign-ins go on until the restart
	} {
		var b bytes.Buffer
		logDashboardProof(slog.New(slog.NewTextHandler(&b, nil)), c.oidc, c.old, c.fresh)
		if got := b.String(); c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}
