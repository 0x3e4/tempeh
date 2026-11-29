package edge

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/verify"
)

// A claimed AI bot from outside its operator's published addresses is
// challenged; from inside them it is verified and counted per operator.
func TestAIBotVerification(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "ranges.json")
	os.WriteFile(cache, []byte(`{"https://openai.com/gptbot.json":{"fetched":"2026-10-27T00:00:00Z","prefixes":["10.9.0.0/24"]},
"https://openai.com/chatgpt-user.json":{"fetched":"2026-10-27T00:00:00Z","prefixes":["127.0.0.0/24"]}}`), 0o644)
	h := newHarness(t, "bots: {ranges: {cache: "+cache+"}}\n")
	if err := h.srv.Identity.Ranges.Load(); err != nil {
		t.Fatal(err)
	}

	resp, ev := h.get("/", map[string]string{"User-Agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"})
	c := ev.Request.Client
	if resp.StatusCode != http.StatusForbidden || ev.Decision.Action != engine.ActionChallenge || ev.Decision.Reason != "ai-bot-unverified" ||
		!c.Verifiable || c.BotVerified || c.Operator != "openai" {
		t.Fatalf("fake GPTBot: %d %+v %+v", resp.StatusCode, ev.Decision, c)
	}

	ua := map[string]string{"User-Agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0; +https://openai.com/bot)"}
	h.get("/", ua)
	resp, ev = h.get("/", ua)
	c = ev.Request.Client
	if resp.StatusCode != http.StatusOK || !c.BotVerified || c.VerifiedBy != "ip_ranges" || c.AIPurpose != "user" || c.OperatorRate1m != 2 {
		t.Fatalf("real ChatGPT-User: %d %+v %+v", resp.StatusCode, ev.Decision, c)
	}

	// Claude-User: no list loaded, so its claim can't be checked either way.
	_, ev = h.get("/", map[string]string{"User-Agent": "Claude-User/1.0"})
	if c := ev.Request.Client; c.Verifiable || ev.Decision.Action == engine.ActionChallenge {
		t.Fatalf("unverifiable Claude-User: %+v %+v", ev.Decision, c)
	}
	// From the addresses an operator documents on a page (Anthropic's
	// outbound ones), with no list loaded: verified.
	saved := verify.BuiltInRanges["Claude-User"]
	verify.BuiltInRanges["Claude-User"] = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	defer func() { verify.BuiltInRanges["Claude-User"] = saved }()
	resp, ev = h.get("/", map[string]string{"User-Agent": "Claude-User/1.0"})
	if c := ev.Request.Client; resp.StatusCode != http.StatusOK || !c.BotVerified || c.VerifiedBy != "ip_ranges" {
		t.Fatalf("Claude-User from Anthropic's addresses: %d %+v %+v", resp.StatusCode, ev.Decision, c)
	}
}

// A crawler that fetches what the site's robots.txt disallows for it is
// blocked, once tempeh has read the file.
func TestRobotsTxt(t *testing.T) {
	h := newHarness(t, "")
	ccbot := map[string]string{"User-Agent": "CCBot/2.0 (https://commoncrawl.org/faq/)"}
	var ev events.Event
	for i := 0; i < 100; i++ {
		_, ev = h.get("/private/page", ccbot)
		if ev.Request.Robots != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ev.Request.Robots != "disallow" || ev.Decision.Action != engine.ActionBlock || ev.Decision.Reason != "robots-txt-ignored" {
		t.Fatalf("disallowed: %q %+v", ev.Request.Robots, ev.Decision)
	}
	if resp, ev := h.get("/public", ccbot); resp.StatusCode != http.StatusOK || ev.Request.Robots != "allow" {
		t.Fatalf("allowed: %d %q", resp.StatusCode, ev.Request.Robots)
	}
	// Browsers are not held to robots.txt.
	if _, ev := h.get("/private/page", browserHeaders); ev.Request.Robots != "" {
		t.Fatalf("browser: %q", ev.Request.Robots)
	}
}

// Regression: a request for a host tempeh does not serve fetches neither
// robots.txt nor an API's document under its name, and so can't take a
// served host's place in the robots.txt cache or decide the document of a
// *. API. That document is fetched under document_host only.
func TestMisdirectedFetchesNothing(t *testing.T) {
	h := newHarness(t, `hosts: [shop.example.com, www.example.com]
robots: {enabled: true}
openapi:
  apis:
    - {host: "*.example.com", document_host: shop.example.com}
`)
	for _, host := range []string{"nosuch.example.com", "evil.example.org"} {
		req, _ := http.NewRequest("GET", h.front.URL+"/api/items", nil)
		req.Host = host
		req.Header.Set("User-Agent", "CCBot/2.0 (https://commoncrawl.org/faq/)")
		if resp, ev := h.do(h.front.Client(), req); resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("%s: %d %+v", host, resp.StatusCode, ev.Decision)
		}
	}
	// A served subdomain loads the one document, under document_host.
	req, _ := http.NewRequest("GET", h.front.URL+"/api/items", nil)
	req.Host = "www.example.com"
	req.Header.Set("User-Agent", "CCBot/2.0 (https://commoncrawl.org/faq/)")
	h.do(h.front.Client(), req)
	time.Sleep(200 * time.Millisecond)
	h.fetched.Range(func(k, _ any) bool {
		if host := k.(string); host != "shop.example.com" && host != "www.example.com" {
			t.Errorf("fetched under %s", host)
		}
		return true
	})
	if _, ok := h.fetched.Load("shop.example.com"); !ok {
		t.Error("the document was not fetched under document_host")
	}
}
