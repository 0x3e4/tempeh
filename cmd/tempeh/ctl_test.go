package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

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
