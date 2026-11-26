package edge

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// Behind a trusted proxy that terminated TLS, a script with a Chrome
// User-Agent but none of Chrome's headers scores for each gap.
func TestBrowserGaps(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	rules := func(hdr map[string]string) ([]string, []string) {
		_, ev := h.get("/", hdr)
		var ids []string
		for _, m := range ev.Decision.Matches {
			ids = append(ids, m.Rule)
		}
		return ev.Request.Client.BrowserGaps, ids
	}
	script := map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "X-Forwarded-Proto": "https"}
	gaps, ids := rules(script)
	if strings.Join(gaps, " ") != "sec-fetch br client-hints" ||
		!slices.Contains(ids, "browser-headers-missing") || !slices.Contains(ids, "browser-headers-missing-several") {
		t.Errorf("script: gaps %v, rules %v", gaps, ids)
	}
	chrome := map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "X-Forwarded-Proto": "https",
		"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Accept-Encoding": "gzip, deflate, br, zstd", "Sec-Ch-Ua": `"Chromium";v="141"`}
	if gaps, ids = rules(chrome); len(gaps) != 0 || slices.Contains(ids, "browser-headers-missing") {
		t.Errorf("chrome: gaps %v, rules %v", gaps, ids)
	}
	delete(script, "X-Forwarded-Proto") // plain HTTP: browsers send none of it
	if gaps, _ = rules(script); len(gaps) != 0 {
		t.Errorf("plain http: gaps %v", gaps)
	}
}

// A page load gets the visitor cookie; sending it back makes the client
// returning, on another network it is worthless, and the upstream never
// sees it.
func TestVisitorCookie(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	page := map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "Accept": "text/html", "Sec-Fetch-Mode": "navigate"}
	resp, ev := h.get("/", page)
	var visit *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == visitorCookie {
			visit = c
		}
	}
	if visit == nil || !visit.HttpOnly || visit.SameSite != http.SameSiteLaxMode || visit.MaxAge != 30*24*3600 || ev.Request.Client.Returning {
		t.Fatalf("first page load: cookie %+v, returning %v", visit, ev.Request.Client.Returning)
	}

	req, _ := http.NewRequest("GET", h.front.URL+"/img.png", nil)
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept-Language", "en")
	req.Header.Set("Cookie", "app=1; "+visitorCookie+"="+visit.Value)
	resp, ev = h.do(h.front.Client(), req)
	if !ev.Request.Client.Returning || ev.Request.Swarm.Returning == 0 {
		t.Errorf("second request: returning %v, swarm %v", ev.Request.Client.Returning, ev.Request.Swarm.Returning)
	}
	if got := h.lastHdr.Get("Cookie"); got != "app=1" {
		t.Errorf("the upstream saw cookies %q", got)
	}
	if len(resp.Cookies()) != 0 {
		t.Error("a returning client got the cookie again")
	}

	// The same cookie from another network (a trusted proxy names another
	// client address) does not count.
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	if _, ev = h.do(h.front.Client(), req); ev.Request.Client.Returning {
		t.Error("the cookie counted on another network")
	}
	req.Header.Del("X-Forwarded-For")
	req.Header.Set("Cookie", visitorCookie+"="+forged(visit.Value))
	if _, ev = h.do(h.front.Client(), req); ev.Request.Client.Returning {
		t.Error("a forged cookie counted")
	}
}

// forged returns a sealed token with one character in its middle changed.
// Its end won't do: the last character of unpadded base64 holds only a few
// bits, so "AA" in place of the last two left one token in 256 as it was.
func forged(token string) string {
	i, c := len(token)/2, byte('A')
	if token[i] == c {
		c = 'B'
	}
	return token[:i] + string(c) + token[i+1:]
}

func TestVisitorCookieOff(t *testing.T) {
	h := newHarness(t, "visitor_cookie: {enabled: false}\n")
	resp, ev := h.get("/", map[string]string{"User-Agent": browserUA, "Accept": "text/html", "Sec-Fetch-Mode": "navigate"})
	if len(resp.Cookies()) != 0 || ev.Request.Swarm.Returning != 1 {
		t.Errorf("off: cookies %v, swarm.returning %v", resp.Cookies(), ev.Request.Swarm.Returning)
	}
}

func TestSharedCacheable(t *testing.T) {
	for v, want := range map[string]bool{"public, max-age=60": true, "max-age=0, S-MAXAGE=600": true,
		"private, max-age=60": false, "no-store": false, "": false} {
		h := http.Header{}
		if v != "" {
			h.Set("Cache-Control", v)
		}
		if got := sharedCacheable(h); got != want {
			t.Errorf("%q: %v", v, got)
		}
	}
}

// A swarm that keeps getting blocked hands its record to its next address;
// a client of the same swarm that came back before is left alone.
func TestSwarmReputation(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	// The middle of one minute: probes on both sides of a minute's end
	// would leave fewer than ten addresses in the window.
	mid := time.Now().Truncate(time.Minute).Add(30 * time.Second)
	h.srv.Swarms.SetClock(func() time.Time { return mid })
	hdr := func(ip string) map[string]string {
		return map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "Accept": "text/html", "X-Forwarded-For": ip}
	}
	for i := range 36 {
		if _, ev := h.get("/.env", hdr(fmt.Sprintf("198.51.100.%d", i%12+1))); ev.Decision.Action != engine.ActionBlock {
			t.Fatalf("probe %d: %s", i, ev.Decision.Action)
		}
	}
	matched := func(ev events.Event) bool {
		return slices.ContainsFunc(ev.Decision.Matches, func(m engine.Match) bool { return m.Rule == "swarm-reputation" })
	}
	_, ev := h.get("/", hdr("203.0.113.9"))
	if !matched(ev) || ev.Request.Swarm.Blocked < 0.9 || ev.Request.Swarm.Penalty < 500 {
		t.Errorf("a new address of the swarm: matched %v, swarm %+v", matched(ev), ev.Request.Swarm)
	}
	if ev.Decision.ShadowAction != engine.ActionChallenge {
		t.Errorf("shadow action %s, want challenge", ev.Decision.ShadowAction)
	}
}

// The rules on the TCP signals compile and fire on what a relayed scraper
// looks like.
func TestTCPRules(t *testing.T) {
	h := newHarness(t, "")
	rs := h.srv.Engine.Rules()
	req := &engine.Request{Method: "GET", Path: "/", Headers: map[string]string{"user-agent": browserUA},
		TCP: engine.TCPInfo{Present: true, OS: "windows", RTTms: 20}, TLS: engine.TLSInfo{Present: true, RTTms: 240}}
	req.Client.ClaimsBrowser, req.Client.UAOSMismatch, req.Client.RTTGapms = true, true, 220
	d := rs.Evaluate(req)
	for _, id := range []string{"ua-os-mismatch", "relayed-connection"} {
		if !slices.ContainsFunc(d.Matches, func(m engine.Match) bool { return m.Rule == id }) {
			t.Errorf("%s did not match: %+v", id, d.Matches)
		}
	}
	if len(d.Errors) > 0 {
		t.Errorf("rule errors: %v", d.Errors)
	}
}

// X-Forwarded-Proto: https from a trusted proxy goes on to the upstream;
// from anyone else it is replaced by what tempeh saw.
func TestForwardedProto(t *testing.T) {
	for _, c := range []struct {
		yaml, want string
	}{{"trusted_proxies: [127.0.0.1]\n", "https"}, {"", "http"}} {
		h := newHarness(t, c.yaml)
		h.get("/", map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "X-Forwarded-Proto": "https"})
		if got := h.lastHdr.Get("X-Forwarded-Proto"); got != c.want {
			t.Errorf("%q: upstream got %q, want %q", c.yaml, got, c.want)
		}
	}
}
