package edge

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

const googlebotUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

// Who names Googlebot from an address that is not Google's is refused; the
// real one, and one whose address tempeh cannot tell, are not.
func TestFakeGooglebot(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "ranges.json")
	write := func(fetched time.Time) {
		t.Helper()
		if err := os.WriteFile(cache, fmt.Appendf(nil, `{"https://developers.google.com/static/crawling/ipranges/common-crawlers.json":{"fetched":%q,"prefixes":["66.249.64.0/19"]}}`,
			fetched.UTC().Format(time.RFC3339)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(time.Now())
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nbots: {ranges: {cache: "+cache+"}}\n")
	h.srv.Identity.DNS = nil // no lookups from a test
	if err := h.srv.Identity.Ranges.Load(); err != nil {
		t.Fatal(err)
	}
	get := func(xff, ua string) (int, engine.Decision, engine.ClientInfo) {
		t.Helper()
		hdr := map[string]string{"User-Agent": ua}
		if xff != "" {
			hdr["X-Forwarded-For"] = xff
		}
		resp, ev := h.get("/", hdr)
		return resp.StatusCode, ev.Decision, ev.Request.Client
	}

	code, d, c := get("34.66.1.2", googlebotUA)
	if code != http.StatusForbidden || d.Action != engine.ActionBlock || d.Reason != "googlebot-fake" || !c.BotRefuted || c.BotVerified {
		t.Errorf("a rented machine: %d %s %q %+v", code, d.Action, d.Reason, c)
	}
	// Put next to a browser's name it is the same claim.
	if code, d, _ := get("34.66.1.3", "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"); code != http.StatusForbidden || d.Reason != "googlebot-fake" {
		t.Errorf("a rented machine, as Googlebot Smartphone: %d %q", code, d.Reason)
	}
	if code, d, c := get("66.249.66.1", googlebotUA); code != http.StatusOK || !c.BotVerified || c.BotRefuted {
		t.Errorf("Googlebot: %d %+v %+v", code, d, c)
	}
	for name, xff := range map[string]string{
		"the proxy's own address":          "",
		"a private address":                "172.18.0.1",
		"a CDN missing in trusted_proxies": "66.249.66.1, 104.16.0.7", // Cloudflare's
		"a proxy missing in it, unknown":   "66.249.66.1, 34.66.1.9",
	} {
		if code, d, c := get(xff, googlebotUA); code != http.StatusOK || c.BotRefuted {
			t.Errorf("%s: %d %q %+v", name, code, d.Reason, c)
		}
	}
	// Refused for the name alone it earns nothing, or a proxy missing in
	// trusted_proxies would be banned for the real one. For what else it
	// does it pays like anyone.
	penalty := func(path string) float64 {
		t.Helper()
		_, ev := h.get(path, map[string]string{"User-Agent": googlebotUA, "X-Forwarded-For": "34.66.1.5"})
		if ev.Decision.Action != engine.ActionBlock {
			t.Errorf("%s: %+v", path, ev.Decision)
		}
		return ev.Request.Client.Penalty
	}
	for range 20 {
		penalty("/")
	}
	if p := penalty("/.env"); p != 0 {
		t.Errorf("penalty after requests refused for the name: %v", p)
	}
	if p := penalty("/"); p == 0 {
		t.Error("no penalty for probing for secrets")
	}
	// The other search engines keep what the site's own rules say.
	if _, d, _ := get("34.66.1.4", "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"); d.Reason == "googlebot-fake" {
		t.Errorf("bingbot: %q", d.Reason)
	}

	// With a list that is no longer kept up to date nobody is refused.
	write(time.Now().Add(-60 * 24 * time.Hour))
	h2 := newHarness(t, "trusted_proxies: [127.0.0.1]\nbots: {ranges: {cache: "+cache+"}}\n")
	h2.srv.Identity.DNS = nil
	if err := h2.srv.Identity.Ranges.Load(); err != nil {
		t.Fatal(err)
	}
	if resp, ev := h2.get("/", map[string]string{"User-Agent": googlebotUA, "X-Forwarded-For": "34.66.1.2"}); resp.StatusCode != http.StatusOK || ev.Request.Client.BotRefuted {
		t.Errorf("an old list: %d %+v", resp.StatusCode, ev.Decision)
	}
}
