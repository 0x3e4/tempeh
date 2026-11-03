package share

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

func blockedEvent() *events.Event {
	return &events.Event{
		Request: engine.Request{
			ID: "6c1f0a9e2b7d4410", Time: time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC),
			ClientIP: "203.0.113.57", Method: "GET", Host: "shop.example.com", Path: "/account",
			Query: "reset_token=s3cr3t&lang=de", Proto: "HTTP/2.0", Status: 403,
			Headers: map[string]string{"user-agent": "curl/8.9.1", "cookie": "session=abc", "authorization": "Bearer xyz"},
			TLS:     engine.TLSInfo{Present: true, JA4: "t13d1516h2_8daaf6152771_02713d6af862", ALPN: "h2"},
			Client: engine.ClientInfo{Category: "tool", Country: "AT", ASOrg: "Example Net", BotScore: 97,
				Rate1m: 14, UATLSMismatch: true},
		},
		Decision: engine.Decision{Action: engine.ActionBlock, Score: 95, Reason: "score 95 >= 80", Matches: []engine.Match{
			{Rule: "reputation", Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: 80},
			{Rule: "scripted-client", Title: "HTTP library or command-line tool", Source: "policy", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: 15},
			{Rule: "shadow-rule", Title: "a rule still in shadow", Source: "policy", Mode: engine.ModeShadow, Action: engine.ActionBlock},
		}},
	}
}

func TestSummaryLeavesOutWhatIsNotNeeded(t *testing.T) {
	rep := Build(blockedEvent(), Summary, "  We blocked curl on purpose.  ")
	data, _ := json.Marshal(rep)
	s := string(data)
	for _, gone := range []string{"203.0.113.57", "s3cr3t", "reset_token", "curl/8.9.1", "session=abc", "xyz",
		"t13d1516h2", "score 95", "80", "shadow"} {
		if strings.Contains(s, gone) {
			t.Errorf("summary holds %q: %s", gone, s)
		}
	}
	for _, kept := range []string{"203.0.113.x", "GET /account?…", "a script, HTTP library or command-line tool",
		"HTTP library or command-line tool", "counted against it", "AT", "Example Net", "We blocked curl on purpose."} {
		if !strings.Contains(s, kept) {
			t.Errorf("summary lacks %q: %s", kept, s)
		}
	}
	if rep.Note != "We blocked curl on purpose." || rep.Technical != nil {
		t.Errorf("note %q, technical %v", rep.Note, rep.Technical)
	}
	if len(rep.Advice) < 3 || !strings.Contains(rep.Advice[0], "command-line tools") {
		t.Errorf("advice %q", rep.Advice)
	}
}

func TestTechnicalAddsWhatADeveloperNeeds(t *testing.T) {
	rep := Build(blockedEvent(), Technical, "")
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.Encode(rep)
	s := buf.String()
	for _, kept := range []string{"203.0.113.57", "reset_token=…", "lang=…", "curl/8.9.1", "t13d1516h2_8daaf6152771_02713d6af862",
		"score 95 >= 80", "added 15", "97 of 100", "TLS handshake does not match"} {
		if !strings.Contains(s, kept) {
			t.Errorf("technical lacks %q: %s", kept, s)
		}
	}
	for _, gone := range []string{"s3cr3t", "session=abc", "xyz", "shadow"} {
		if strings.Contains(s, gone) {
			t.Errorf("technical holds %q: %s", gone, s)
		}
	}
}

func TestMask(t *testing.T) {
	for ip, want := range map[string]string{
		"198.51.100.7":        "198.51.100.x",
		"::ffff:198.51.100.7": "198.51.100.x",
		"2001:db8:aa:bb::1":   "2001:db8:aa::/48",
		"not an address":      "unknown",
	} {
		if got := Mask(ip); got != want {
			t.Errorf("Mask(%q) = %q, want %q", ip, got, want)
		}
	}
}

func TestTokens(t *testing.T) {
	tok, hash := Token()
	tok2, _ := Token()
	if tok == tok2 || !ValidToken(tok) || Hash(tok) != hash || len(hash) != 64 {
		t.Fatalf("token %q hash %q", tok, hash)
	}
	for _, bad := range []string{"", "short", strings.Repeat("a", 23), "aaaaaaaaaaaaaaaaaaaa+/", "../../../etc/passwd...."} {
		if ValidToken(bad) {
			t.Errorf("ValidToken(%q)", bad)
		}
	}
}
