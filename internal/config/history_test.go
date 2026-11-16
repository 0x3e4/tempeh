package config

import (
	"strings"
	"testing"
	"time"
)

// events.history takes Graylog, Loki, OpenSearch or Elasticsearch, with a
// token (or password) from the environment (or a file), never written into
// tempeh.yaml, only what the one named reads, and fills in its defaults.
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
	for _, good := range []string{
		`{from: loki, url: "http://loki:3100"}`,
		`{from: loki, url: "https://logs.example.com/loki-gw", user: tempeh, token: "env:T", tenant: "team-a", labels: {env: prod}}`,
		`{from: opensearch, url: "https://opensearch:9200", index: "logs-tempeh-*", user: tempeh, token: "file:/run/secrets/os"}`,
		`{from: elasticsearch, url: "https://es:9200", index: "graylog_*,other:logs", time_field: timestamp, token: "env:ES_KEY"}`,
	} {
		if _, err := loadRoutes(t, "upstream: http://app:8080\nevents:\n  history: "+good+"\n"); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	if c, err := loadRoutes(t, "upstream: http://app:8080\nevents:\n  history: {from: opensearch, url: \"http://os:9200\", index: logs}\n"); err != nil || c.Events.History.TimeField != "@timestamp" {
		t.Errorf("time_field default: %v", err)
	}
	for _, bad := range []string{
		`{from: vector, url: "https://l"}`,
		`{from: graylog, url: "https://graylog"}`,
		`{from: graylog, url: "https://graylog", user: a, token: "env:T"}`,
		`{from: loki, url: "http://loki", token: "secret"}`,
		`{from: loki, url: "http://loki", user: tempeh}`,
		`{from: loki, url: "http://loki", user: "a:b", token: "env:T"}`,
		`{from: loki, url: "http://loki", tenant: "a b"}`,
		`{from: loki, url: "http://loki", labels: {action: block}}`,
		`{from: loki, url: "http://loki", labels: {"bad-name": x}}`,
		`{from: loki, url: "http://loki", index: logs}`,
		`{from: loki, url: "http://loki", streams: [abc]}`,
		`{from: opensearch, url: "http://os:9200"}`,
		`{from: opensearch, url: "http://os:9200", index: "logs/_delete"}`,
		`{from: opensearch, url: "http://os:9200", index: "Logs"}`,
		`{from: opensearch, url: "http://os:9200", index: logs, time_field: "a b"}`,
		`{from: opensearch, url: "http://os:9200", index: logs, tenant: x}`,
		`{from: graylog, url: "https://graylog", token: "env:T", time_field: timestamp}`,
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
