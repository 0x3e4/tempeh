package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/explain"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/state"
)

// The names served, and where they come from; text from the dashboard is
// escaped like anything else a terminal prints.
func TestPrintHosts(t *testing.T) {
	var b bytes.Buffer
	printHosts(&b, &api.HostsReport{Any: true})
	if !strings.Contains(b.String(), "any name is served") {
		t.Errorf("empty list: %q", b.String())
	}
	b.Reset()
	printHosts(&b, &api.HostsReport{Config: []string{"shop.example.com"},
		Added: []state.HostEntry{{Name: "*.example.org", By: "al\x1b[2Jice", Added: time.Now()}}})
	out := b.String()
	if !strings.Contains(out, "shop.example.com\ttempeh.yaml") || !strings.Contains(out, "*.example.org\tadded by al") ||
		strings.Contains(out, "\x1b") {
		t.Errorf("list: %q", out)
	}
}

func TestPrintRoutes(t *testing.T) {
	var b bytes.Buffer
	printRoutes(&b, &api.RoutesReport{Main: "http://172.30.0.10:8081",
		Config: []api.RouteInfo{{Host: "*.example.org", Upstream: "https://a.example.net"}},
		Added:  []state.RouteEntry{{Host: "app.example.com", Upstream: "https://b.example.net", By: "alice", Added: time.Now()}}})
	out := b.String()
	if !strings.Contains(out, "*.example.org\thttps://a.example.net\ttempeh.yaml") || !strings.Contains(out, "app.example.com\thttps://b.example.net\tadded by alice") ||
		!strings.Contains(out, "everything else\thttp://172.30.0.10:8081") {
		t.Errorf("%q", out)
	}
}

func TestPrintBots(t *testing.T) {
	var b bytes.Buffer
	printBots(&b, &api.BotsReport{Categories: []string{"search_engine", "ai_crawler"},
		Rules: []state.BotRule{{Category: "ai_crawler", Action: state.BotBlock, By: "alice", Added: time.Now()}}})
	out := b.String()
	if !strings.Contains(out, "search_engine\trules decide\n") || !strings.Contains(out, "ai_crawler\tall blocked\tset by alice") {
		t.Errorf("%q", out)
	}
}

// Regression: client-controlled values (SNI, host, path) must not reach the
// terminal as escape sequences or fake lines.
func TestExplainNeutralizesControlCharacters(t *testing.T) {
	evil := "a\x1b]0;PWNED\a\x1b[2J\x1b[1;31mfake\nDecision: ALLOW\u009b"
	ev := events.Event{Request: engine.Request{ID: "1", Method: "GET", Host: evil, Path: "/" + evil,
		Headers: map[string]string{"user-agent": evil}}}
	ev.Request.TLS = engine.TLSInfo{Present: true, SNI: evil, ALPN: evil, JA4: evil}
	ev.Decision.Reason = evil
	var b bytes.Buffer
	explain.Write(&b, &ev)
	out := b.String()
	if strings.ContainsAny(out, "\x1b\a\u009b") {
		t.Errorf("escape sequence reached the output:\n%q", out)
	}
	if strings.Contains(out, "\nDecision: ALLOW") {
		t.Errorf("attacker could inject a line:\n%s", out)
	}
	if !strings.Contains(out, `\x1b]0;PWNED`) {
		t.Errorf("value should stay visible in escaped form:\n%s", out)
	}
}

func TestPrintLogOutput(t *testing.T) {
	var b bytes.Buffer
	printLogOutput(&b, logship.OutputStatus{Name: "graylog", Type: "gelf", URL: "tcp://logs.example.net:12201", Streams: []string{"events", "audit"},
		Events: "all", State: "down", Failed: 3, LastError: "dial tcp: lookup logs.example.net: no such host", LastErrorAt: time.Now()})
	out := b.String()
	if !strings.Contains(out, "log output graylog (gelf tcp://logs.example.net:12201, streams events audit, events all): FAILING; sent 0, failed 3, dropped 0\n") ||
		!strings.Contains(out, "last error ") || !strings.Contains(out, "no such host") {
		t.Errorf("%q", out)
	}
}
