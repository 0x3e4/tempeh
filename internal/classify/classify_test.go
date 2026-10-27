package classify

import (
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

func TestApply(t *testing.T) {
	cases := []struct {
		ua, category, family string
	}{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36", Browser, "chrome"},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0", Browser, "firefox"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15", Browser, "safari"},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", AICrawler, "gptbot"},
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", SearchEngine, "googlebot"},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0; +https://openai.com/bot)", AIAssistant, "chatgpt-user"},
		{"python-requests/2.32.3", Tool, "python-requests"},
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/141.0.0.0 Safari/537.36", Tool, "headlesschrome"},
		{"sqlmap/1.8.2#stable (https://sqlmap.org)", Scanner, "sqlmap"},
		{"", Unknown, "none"},
		{"SomethingElse/1.0", Unknown, "other"},
	}
	for _, c := range cases {
		r := &engine.Request{Headers: map[string]string{"user-agent": c.ua}}
		Apply(r, nil)
		if r.Client.Category != c.category || r.Client.UAFamily != c.family {
			t.Errorf("%q: got %s/%s, want %s/%s", c.ua, r.Client.Category, r.Client.UAFamily, c.category, c.family)
		}
	}
}

func TestMismatch(t *testing.T) {
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
	cases := []struct {
		name string
		tls  engine.TLSInfo
		want bool
	}{
		{"real chrome", engine.TLSInfo{Source: "edge", Present: true, JA4: "t13d1516h2_x_y", ALPN: "h2", GREASE: true}, false},
		{"no grease", engine.TLSInfo{Source: "edge", Present: true, JA4: "t13d1516h2_x_y", ALPN: "h2"}, true},
		{"no h2", engine.TLSInfo{Source: "edge", Present: true, JA4: "t13d1516h1_x_y", ALPN: "http/1.1", GREASE: true}, true},
		{"hello not parsed", engine.TLSInfo{Source: "edge", Present: true}, true},
		{"from proxy header", engine.TLSInfo{Source: "header", Present: true, JA4: "t13d1516h2_x_y", ALPN: "h2"}, false},
		{"plain http", engine.TLSInfo{}, false},
	}
	for _, c := range cases {
		r := &engine.Request{Headers: map[string]string{"user-agent": chrome}, TLS: c.tls}
		Apply(r, nil)
		if r.Client.UATLSMismatch != c.want {
			t.Errorf("%s: mismatch = %v, want %v", c.name, r.Client.UATLSMismatch, c.want)
		}
	}
}

type fakeVerifier map[string]bool

func (f fakeVerifier) Bot(bot, ip string) (string, bool) {
	if f[bot+"|"+ip] {
		return "dns", true
	}
	return "", true
}

// Signature accepts any request whose Signature-Agent is the ChatGPT one.
func (f fakeVerifier) Signature(r *engine.Request) (Agent, bool) {
	if r.Headers["signature-agent"] == `"https://chatgpt.com"` {
		return Agent{Origin: "https://chatgpt.com", Name: "ChatGPT agent", Operator: "openai", Purpose: "agent"}, true
	}
	return Agent{}, false
}

func TestAIClients(t *testing.T) {
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
	v := fakeVerifier{"ChatGPT-User|20.0.0.1": true}

	r := &engine.Request{ClientIP: "20.0.0.1", Headers: map[string]string{
		"user-agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0; +https://openai.com/bot)"}}
	Apply(r, v)
	c := r.Client
	if c.Category != AIAssistant || c.Operator != "openai" || c.AIPurpose != "user" || !c.BotVerified || c.VerifiedBy != "dns" || !c.Verifiable {
		t.Errorf("verified ChatGPT-User: %+v", c)
	}

	r = &engine.Request{ClientIP: "198.51.100.9", Headers: map[string]string{"user-agent": "Mozilla/5.0 (compatible; GPTBot/1.2)"}}
	Apply(r, v)
	if c := r.Client; c.BotVerified || !c.Verifiable || c.Operator != "openai" || c.AIPurpose != "training" {
		t.Errorf("GPTBot from elsewhere: %+v", c)
	}

	// ChatGPT agent: a Chrome User-Agent, identified by its signature.
	r = &engine.Request{ClientIP: "198.51.100.9", Headers: map[string]string{"user-agent": chrome, "signature-agent": `"https://chatgpt.com"`},
		TLS: engine.TLSInfo{Source: "edge", Present: true, JA4: "t13d1516h2_x_y", ALPN: "h2"}}
	Apply(r, v)
	if c := r.Client; c.Category != AIAgent || c.SignatureAgent != "https://chatgpt.com" || c.VerifiedBy != "signature" ||
		c.Bot != "ChatGPT agent" || c.UAFamily != "chrome" || c.ClaimsBrowser || c.UATLSMismatch {
		t.Errorf("signed agent: %+v", c)
	}
}

// Naming a crawler must not switch off the browser checks unless the claim
// is verified, and must not outrank a tool token.
func TestCrawlerClaims(t *testing.T) {
	goTLS := engine.TLSInfo{Source: "edge", Present: true, JA4: "t13i1310h2_x_y", ALPN: "h2"}
	spoof := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Googlebot/2.1"
	v := fakeVerifier{"Googlebot|66.249.66.1": true}

	r := &engine.Request{ClientIP: "203.0.113.5", Headers: map[string]string{"user-agent": spoof}, TLS: goTLS}
	Apply(r, v)
	if r.Client.BotVerified || !r.Client.ClaimsBrowser || !r.Client.UATLSMismatch {
		t.Errorf("unverified Googlebot claim: %+v", r.Client)
	}

	r = &engine.Request{ClientIP: "66.249.66.1", Headers: map[string]string{"user-agent": spoof}, TLS: goTLS}
	Apply(r, v)
	if !r.Client.BotVerified || r.Client.ClaimsBrowser || r.Client.UATLSMismatch || r.Client.Category != SearchEngine {
		t.Errorf("verified Googlebot: %+v", r.Client)
	}

	r = &engine.Request{Headers: map[string]string{"user-agent": "python-requests/2.32.3 (compatible; Googlebot/2.1)"}}
	Apply(r, v)
	if r.Client.Category != Tool {
		t.Errorf("tool token should win over crawler name: %s", r.Client.Category)
	}
}
