package share

import (
	"encoding/json"
	"fmt"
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

// A report about several decisions says what they share once and each
// request on a line; the summary masks the addresses there too.
func TestBuildMany(t *testing.T) {
	a, b, c := *blockedEvent(), *blockedEvent(), *blockedEvent()
	b.Request.ID, b.Request.Path, b.Request.Time = "6c1f0a9e2b7d4411", "/wp-login.php", a.Request.Time.Add(time.Minute)
	c.Request.ID, c.Request.ClientIP, c.Request.Host = "6c1f0a9e2b7d4412", "203.0.113.99", "api.example.com"
	c.Request.Time = a.Request.Time.Add(2 * time.Minute)
	rep := BuildMany([]events.Event{c, b, a}, Summary, "Your network", "from network AS64500")
	if len(rep.Items) != 3 || rep.Scope != "from network AS64500" || rep.Host != "2 sites" || rep.Action != "block" ||
		!rep.Time.Equal(a.Request.Time) || !rep.Until.Equal(c.Request.Time) {
		t.Fatalf("%+v", rep)
	}
	if rep.Client[0].Value != "2 different" || rep.Items[0].Host != "api.example.com" ||
		!strings.HasPrefix(rep.Items[0].Request, "203.0.113.x  GET /account?…") {
		t.Errorf("client %+v, first item %+v", rep.Client, rep.Items[0])
	}
	data, _ := json.Marshal(rep)
	for _, gone := range []string{"203.0.113.57", "203.0.113.99", "s3cr3t", "curl/8.9.1"} {
		if strings.Contains(string(data), gone) {
			t.Errorf("the summary holds %q", gone)
		}
	}
	if !strings.Contains(string(data), "HTTP library or command-line tool (3 times)") {
		t.Errorf("rules: %+v", rep.Rules)
	}
	if last := rep.Advice[len(rep.Advice)-1]; last != closing {
		t.Errorf("advice ends with %q", last)
	}
}

// A scanner's thousand requests are one line with how often and from how
// many addresses; every decision is counted, and the lines beyond
// MaxItems are said, not listed.
func TestBuildManyGroups(t *testing.T) {
	base := blockedEvent()
	var evs []events.Event
	at := base.Request.Time.Add(time.Hour)
	add := func(path, ip string) {
		e := *base
		e.Request.ID = fmt.Sprintf("%016x", len(evs))
		e.Request.Path, e.Request.ClientIP, e.Request.Time = path, ip, at.Add(-time.Duration(len(evs))*time.Second)
		evs = append(evs, e)
	}
	for i := range 1000 {
		add("/wp-login.php", fmt.Sprintf("203.0.113.%d", i%40))
	}
	for i := range MaxItems + 5 {
		add(fmt.Sprintf("/probe-%d", i), "198.51.100.7")
	}
	rep := BuildMany(evs, Summary, "", "from network AS64500")
	if rep.Total != 1000+MaxItems+5 || rep.Actions["block"] != rep.Total || len(rep.Items) != MaxItems ||
		rep.More != 6 || rep.MoreRequests != 6 {
		t.Fatalf("total %d actions %v items %d more %d/%d", rep.Total, rep.Actions, len(rep.Items), rep.More, rep.MoreRequests)
	}
	top := rep.Items[0]
	if top.Count != 1000 || top.Request != "40 addresses  GET /wp-login.php?…" || top.Reference != evs[0].Request.ID ||
		!top.Time.Equal(evs[0].Request.Time) || !top.First.Equal(evs[999].Request.Time) {
		t.Fatalf("the scanner's line: %+v", top)
	}
	// Lines of one request: no count, the address masked, newest first.
	if one := rep.Items[1]; one.Count != 0 || !one.First.IsZero() || one.Request != "198.51.100.x  GET /probe-0?…" {
		t.Fatalf("a single request: %+v", one)
	}
	if !strings.Contains(fmt.Sprint(rep.Rules), "(1205 times)") {
		t.Errorf("rules: %+v", rep.Rules)
	}

	// Technical: the score on each line, a range when it varies.
	evs[1].Decision.Score = 120
	tech := BuildMany(evs[:3], Technical, "", "")
	if len(tech.Items) != 1 || !strings.HasPrefix(tech.Items[0].Why, "score 95 to 120; ") {
		t.Fatalf("technical: %+v", tech.Items)
	}
}
