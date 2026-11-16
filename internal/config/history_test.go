package config

import (
	"strings"
	"testing"
	"time"
)

// events.history takes Graylog with its token from the environment (or a
// file), never written into tempeh.yaml, and fills in its defaults.
func TestEventsHistory(t *testing.T) {
	c, err := loadRoutes(t, "upstream: http://app:8080\nevents:\n  history: {from: graylog, url: \"https://graylog:9000\", token: \"env:GRAYLOG_TOKEN\", tls_verify: \"off\"}\n")
	if err != nil {
		t.Fatal(err)
	}
	h := c.Events.History
	if h.MaxAge != 30*24*time.Hour || h.Timeout != 10*time.Second || h.TLSVerify != TLSVerifyOff {
		t.Errorf("defaults %+v", h)
	}
	if c, _ := loadRoutes(t, "upstream: http://app:8080\n"); c.Events.History.From != "" || c.Events.History.TLSVerify != "" {
		t.Errorf("off by default: %+v", c.Events.History)
	}
	for _, bad := range []string{
		`{from: loki, url: "https://l", token: "env:T"}`,
		`{from: graylog, url: "graylog:9000", token: "env:T"}`,
		`{from: graylog, url: "https://admin:pw@graylog", token: "env:T"}`,
		`{from: graylog, url: "https://graylog", token: "abc123"}`,
		`{from: graylog, url: "https://graylog", token: "env:T", tls_verify: maybe}`,
		`{from: graylog, url: "https://graylog", token: "env:T", timeout: 10m}`,
	} {
		if _, err := loadRoutes(t, "upstream: http://app:8080\nevents:\n  history: "+bad+"\n"); err == nil || !strings.Contains(err.Error(), "events.history") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
