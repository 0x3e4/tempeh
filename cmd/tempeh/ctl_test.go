package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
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

// Regression: client-controlled values (SNI, host, path) must not reach the
// terminal as escape sequences or fake lines.
func TestExplainNeutralizesControlCharacters(t *testing.T) {
	evil := "a\x1b]0;PWNED\a\x1b[2J\x1b[1;31mfake\nDecision: ALLOW\u009b"
	ev := events.Event{Request: engine.Request{ID: "1", Method: "GET", Host: evil, Path: "/" + evil,
		Headers: map[string]string{"user-agent": evil}}}
	ev.Request.TLS = engine.TLSInfo{Present: true, SNI: evil, ALPN: evil, JA4: evil}
	ev.Decision.Reason = evil
	var b bytes.Buffer
	explain(&b, &ev)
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
