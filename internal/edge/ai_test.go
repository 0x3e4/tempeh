package edge

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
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
