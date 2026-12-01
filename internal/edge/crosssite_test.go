package edge

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/state"
)

// crossSiteHarness: the shipped defaults (block_penalty 25, thresholds 50/80,
// offender_bans.penalty 300, first 10m), clients behind a CDN.
func crossSiteHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nstate: {block_penalty: 25, offender_bans: {penalty: 300, first: 10m, max: 24h}}\n")
	h.srv.Offenders, _ = state.NewOffenders("", time.Hour)
	return h
}

// What Chrome sends for <img src="https://victim.example/.env?n"> on
// https://attacker.example/ (no cookies: SameSite=Lax by default).
func imgEmbed(client string) map[string]string {
	return map[string]string{
		"User-Agent":         browserUA,
		"Accept":             "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
		"Accept-Language":    "en-US,en;q=0.9",
		"Accept-Encoding":    "gzip, deflate, br, zstd",
		"Referer":            "https://attacker.example/",
		"Sec-Fetch-Site":     "cross-site",
		"Sec-Fetch-Mode":     "no-cors",
		"Sec-Fetch-Dest":     "image",
		"Sec-Ch-Ua":          `"Chromium";v="141", "Not?A_Brand";v="8"`,
		"Sec-Ch-Ua-Mobile":   "?0",
		"Sec-Ch-Ua-Platform": `"Linux"`,
		"X-Forwarded-For":    client,
	}
}

// The visitor's own navigation on the protected site.
func ownPage(client string) map[string]string {
	return map[string]string{
		"User-Agent":         browserUA,
		"Accept":             "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Accept-Language":    "en-US,en;q=0.9",
		"Accept-Encoding":    "gzip, deflate, br, zstd",
		"Sec-Fetch-Site":     "none",
		"Sec-Fetch-Mode":     "navigate",
		"Sec-Fetch-Dest":     "document",
		"Sec-Fetch-User":     "?1",
		"Sec-Ch-Ua":          `"Chromium";v="141", "Not?A_Brand";v="8"`,
		"Sec-Ch-Ua-Mobile":   "?0",
		"Sec-Ch-Ua-Platform": `"Linux"`,
		"X-Forwarded-For":    client,
	}
}

// A page with many <img> tags pointing at blocked URLs gets each refused,
// but bans neither its visitor nor anyone behind the visitor's address.
func TestCrossSiteEmbedsBanNobody(t *testing.T) {
	h := crossSiteHarness(t)
	const office = "203.0.113.10"
	for i := range 50 {
		resp, _ := h.get(fmt.Sprintf("/.env?%d", i), imgEmbed(office))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("embed %d not refused: %d", i, resp.StatusCode)
		}
	}
	if b := offenderBan(h, office); b != nil {
		t.Fatalf("banned for another site's embeds: %+v", b)
	}
	resp, ev := h.get("/", ownPage(office))
	if resp.StatusCode != http.StatusOK || ev.Ban != "" {
		t.Errorf("a colleague behind the same address: %d %q", resp.StatusCode, ev.Decision.Reason)
	}
}

// A block that only the client's reputation decided earns no penalty:
// the client's ordinary page views no longer keep it up and lead to a ban.
func TestReputationOnlyBlockEarnsNothing(t *testing.T) {
	h := crossSiteHarness(t)
	const client = "198.51.100.20"
	direct := ownPage(client) // typed in: held against the client
	for i := range 4 {
		h.get(fmt.Sprintf("/.env?%d", i), direct)
	}
	resp, ev := h.get("/", ownPage(client))
	if resp.StatusCode != http.StatusForbidden || !ev.Decision.OnlyReputation(engine.Thresholds{Block: 80}) {
		t.Fatalf("the reputation does not block alone: %d %q", resp.StatusCode, ev.Decision.Reason)
	}
	for range 20 {
		h.get("/", ownPage(client))
	}
	if b := offenderBan(h, client); b != nil {
		t.Errorf("banned for ordinary page views: %+v", b)
	}
}

// A scanner gets no discount: without the headers of a browser's
// cross-site request its probes add up to a ban as before.
func TestScannerStillBanned(t *testing.T) {
	h := crossSiteHarness(t)
	const client = "192.0.2.99"
	hdr := map[string]string{"User-Agent": "Mozilla/5.0 zgrab/0.x", "Accept": "*/*", "X-Forwarded-For": client}
	for i := range 50 {
		h.get(fmt.Sprintf("/.env?%d", i), hdr)
		if offenderBan(h, client) != nil {
			return
		}
	}
	t.Fatal("a scanner is no longer banned")
}

// The other embeds a page can fire: an iframe (navigate), fetch no-cors,
// an auto-submitted form (POST, navigate), a prefetch.
func TestCrossSiteEmbedKindsBanNobody(t *testing.T) {
	for _, k := range []struct{ name, method, mode, dest string }{
		{"iframe", "GET", "navigate", "iframe"},
		{"fetch-no-cors", "GET", "no-cors", "empty"},
		{"form-post", "POST", "navigate", "document"},
		{"prefetch", "GET", "no-cors", "empty"},
	} {
		t.Run(k.name, func(t *testing.T) {
			h := crossSiteHarness(t)
			const client = "192.0.2.77"
			for i := range 50 {
				req, _ := http.NewRequest(k.method, fmt.Sprintf("%s/.env?%d", h.front.URL, i), strings.NewReader(""))
				for hk, v := range imgEmbed(client) {
					req.Header.Set(hk, v)
				}
				req.Header.Set("Accept", "text/html,*/*")
				req.Header.Set("Sec-Fetch-Mode", k.mode)
				req.Header.Set("Sec-Fetch-Dest", k.dest)
				if k.method == "POST" {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					req.Header.Set("Origin", "https://attacker.example")
				}
				h.do(h.front.Client(), req)
			}
			if b := offenderBan(h, client); b != nil {
				t.Errorf("%s: banned: %+v", k.name, b)
			}
		})
	}
}

// A page's embeds arrive at once (HTTP/2): the cap holds for a burst of
// concurrent requests too, and the visitor's next own page view bans no
// one.
func TestCrossSiteBurstBansNobody(t *testing.T) {
	h := crossSiteHarness(t)
	const client = "203.0.113.30"
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.get(fmt.Sprintf("/.env?%d", i), imgEmbed(client))
		}()
	}
	wg.Wait()
	h.get("/", ownPage(client))
	if b := offenderBan(h, client); b != nil {
		t.Errorf("banned after a burst of embeds: %+v", b)
	}
	if st, _ := h.srv.Tracker.Lookup(netip.MustParseAddr(client)); st.Penalty >= 80 {
		t.Errorf("reputation %v after a burst of embeds", st.Penalty)
	}
}

// A page elsewhere that makes its visitor's browser fire requests in the
// background (fetch no-cors, more than flood allows) trips flood on those
// requests, not on the visitor's own page views; and bans no one.
func TestCrossSiteFloodSparesOwnRequests(t *testing.T) {
	h := crossSiteHarness(t)
	const office = "203.0.113.40"
	fetch := imgEmbed(office)
	fetch["Accept"], fetch["Sec-Fetch-Dest"], fetch["Sec-Fetch-Mode"] = "*/*", "empty", "no-cors"
	var last events.Event
	for i := range 1300 {
		_, last = h.get(fmt.Sprintf("/?n=%d", i), fetch)
	}
	if findMatch(last, "flood") == nil {
		t.Errorf("the background flood itself is not refused: %s", rules(last))
	}
	resp, ev := h.get("/", ownPage(office))
	if resp.StatusCode != http.StatusOK || ev.Request.Client.Rate1m > 5 {
		t.Errorf("the visitor's own page: %d, rate %d, %q", resp.StatusCode, ev.Request.Client.Rate1m, ev.Decision.Reason)
	}
	if b := offenderBan(h, office); b != nil {
		t.Errorf("banned: %+v", b)
	}
}

// A client's reputation counts on every host, so what another site's page
// builds stays below the lowest block any host is decided by, and below
// the reputation that bans or drops in the kernel: a page embedding a lax
// host's URLs gets its visitor neither blocked on a strict host nor banned.
func TestCrossSiteCeilingAcrossHosts(t *testing.T) {
	onHost := func(h *harness, host, path string, hdr map[string]string) (*http.Response, events.Event) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+path, nil)
		req.Host = host
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		return h.do(h.front.Client(), req)
	}
	for name, cfg := range map[string]string{
		"hosts of their own": "thresholds: {hosts: {shop.example.com: {block: 60}, lax.example.com: {block: 200}}}\n",
		"a ban below block":  "state: {block_penalty: 25, offender_bans: {penalty: 40, first: 10m, max: 24h}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			yaml := "trusted_proxies: [127.0.0.1]\nstate: {block_penalty: 25, offender_bans: {penalty: 300, first: 10m, max: 24h}}\n"
			if strings.HasPrefix(cfg, "state:") {
				yaml = "trusted_proxies: [127.0.0.1]\n"
			}
			h := newHarness(t, yaml+cfg)
			h.srv.Offenders, _ = state.NewOffenders("", time.Hour)
			const office = "203.0.113.50"
			for i := range 50 {
				if resp, _ := onHost(h, "lax.example.com", fmt.Sprintf("/.env?%d", i), imgEmbed(office)); resp.StatusCode != http.StatusForbidden {
					t.Fatalf("embed %d not refused: %d", i, resp.StatusCode)
				}
			}
			for _, host := range []string{"shop.example.com", "lax.example.com", "other.example.com"} {
				resp, ev := onHost(h, host, "/", ownPage(office))
				if resp.StatusCode != http.StatusOK || ev.Ban != "" {
					t.Errorf("the visitor's own page on %s: %d %q", host, resp.StatusCode, ev.Decision.Reason)
				}
			}
			if b := offenderBan(h, office); b != nil {
				t.Errorf("banned for another site's embeds: %+v", b)
			}
		})
	}
}
