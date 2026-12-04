package edge

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// challengeHarness challenges every request under /guarded.
func challengeHarness(t *testing.T) *harness {
	t.Helper()
	return guardedHarness(t, "challenge: {difficulty: 8}\n")
}

// guardedHarness is challengeHarness with other settings.
func guardedHarness(t *testing.T, extraYAML string) *harness {
	t.Helper()
	dir := t.TempDir()
	rule := `rules:
  - id: test-challenge
    title: Guarded area
    when: req.path_normalized.startsWith("/guarded")
    action: challenge
`
	if err := os.WriteFile(filepath.Join(dir, "challenge.yaml"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	return newHarness(t, "policies: [../../policies, "+dir+"]\n"+extraYAML)
}

var tokenAttr = regexp.MustCompile(`data-token="([A-Za-z0-9_-]+)"`)

// page fetches a challenge page and returns its token.
func (h *harness) page(path string, hdr map[string]string, cookies ...*http.Cookie) (*http.Response, events.Event, string) {
	h.t.Helper()
	req, _ := http.NewRequest("GET", h.front.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := h.front.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	token := ""
	if m := tokenAttr.FindSubmatch(b); m != nil {
		token = string(m[1])
	}
	return resp, h.srv.Events.Recent(1, nil)[0], token
}

func (h *harness) answer(hdr map[string]string, token, nonce string) (*http.Response, events.Event) {
	h.t.Helper()
	form := url.Values{"token": {token}, "nonce": {nonce}, "checks": {cleanChecks(hdr["User-Agent"], hdr["Accept-Language"])}}
	req, _ := http.NewRequest("POST", h.front.URL+ChallengePath, strings.NewReader(form.Encode()))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return h.do(h.front.Client(), req)
}

// proof finds a nonce whose hash has (good) or lacks (!good) the zero bits.
func proof(token string, difficulty int, good bool) string {
	for n := 0; ; n++ {
		s := strconv.Itoa(n)
		if (leadingZeros(sha256.Sum256([]byte(token+s))) >= difficulty) == good {
			return s
		}
	}
}

func TestChallengeFlow(t *testing.T) {
	h := challengeHarness(t)

	resp, ev, token := h.page("/guarded/a?x=1", browserHeaders)
	if resp.StatusCode != http.StatusForbidden || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'nonce-") || token == "" {
		t.Fatalf("challenge page: %d %v token %q", resp.StatusCode, resp.Header, token)
	}
	if ev.Decision.Action != engine.ActionChallenge || ev.Decision.Reason != "test-challenge" {
		t.Fatalf("event: %+v", ev.Decision)
	}
	if h.hits.Load() != 0 {
		t.Fatal("a challenged request reached the upstream")
	}

	// Not a navigation: no page, a plain 403.
	api := map[string]string{"User-Agent": browserUA, "Accept": "application/json", "Sec-Fetch-Mode": "cors"}
	if resp, _, tok := h.page("/guarded/api", api); resp.StatusCode != http.StatusForbidden || tok != "" ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("api request: %d %v", resp.StatusCode, resp.Header)
	}

	resp, ev = h.answer(browserHeaders, token, proof(token, 8, true))
	var clearance *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == clearanceCookie {
			clearance = c
		}
	}
	if resp.StatusCode != http.StatusNoContent || clearance == nil || !clearance.HttpOnly ||
		clearance.SameSite != http.SameSiteLaxMode || clearance.MaxAge != 3600 || ev.Decision.Action != engine.ActionAllow {
		t.Fatalf("solved: %d %v %+v", resp.StatusCode, resp.Header, ev.Decision)
	}
	if h.hits.Load() != 0 {
		t.Fatal("the answer reached the upstream")
	}

	// With the clearance the request goes through, and the upstream does
	// not see the cookie.
	resp, ev, _ = h.page("/guarded/a", browserHeaders, clearance, &http.Cookie{Name: "app", Value: "1"})
	if resp.StatusCode != http.StatusOK || ev.Decision.Action != engine.ActionAllow ||
		!strings.HasPrefix(ev.Decision.Reason, "cleared by an earlier challenge") {
		t.Fatalf("cleared: %d %+v", resp.StatusCode, ev.Decision)
	}
	if got := h.lastHdr.Get("Cookie"); got != "app=1" {
		t.Fatalf("upstream got Cookie %q", got)
	}

	// The clearance is bound to the client and signed.
	other := map[string]string{"User-Agent": browserUA + " Edg/141.0", "Accept": "text/html"}
	if resp, _, _ := h.page("/guarded/a", other, clearance); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("clearance worked for another User-Agent: %d", resp.StatusCode)
	}
	forged := *clearance
	// Change a character in the middle: the last one partly holds padding
	// bits, so changing it does not always change the bytes.
	b := []byte(forged.Value)
	if b[10] == 'A' {
		b[10] = 'B'
	} else {
		b[10] = 'A'
	}
	forged.Value = string(b)
	if resp, _, _ := h.page("/guarded/a", browserHeaders, &forged); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forged clearance accepted: %d", resp.StatusCode)
	}
	if got := h.srv.Counters.Challenged.Load(); got != 4 {
		t.Fatalf("challenged = %d, want 4", got)
	}

	// A wrong proof is refused and counts against the client.
	resp, ev = h.answer(browserHeaders, token, proof(token, 8, false))
	if resp.StatusCode != http.StatusForbidden || ev.Decision.Action != engine.ActionBlock ||
		ev.Decision.Reason != "challenge answer: wrong proof of work" || h.srv.Counters.ChallengesFailed.Load() != 1 {
		t.Fatalf("wrong proof: %d %+v", resp.StatusCode, ev.Decision)
	}
	// So is a token issued to another client (another User-Agent).
	if resp, ev = h.answer(other, token, proof(token, 8, true)); ev.Decision.Reason != "challenge answer: issued to another client" {
		t.Fatalf("other client: %d %+v", resp.StatusCode, ev.Decision)
	}
}

func TestChallengeExpiredAndKey(t *testing.T) {
	h := challengeHarness(t)
	req := &engine.Request{ClientIP: "127.0.0.1", Host: strings.TrimPrefix(h.front.URL, "http://"),
		Headers: map[string]string{"user-agent": browserUA}}
	old := h.srv.newChallenge(req, 8, false, time.Now().Add(-challengeTTL-time.Minute))
	resp, ev := h.answer(browserHeaders, old, proof(old, 8, true))
	if resp.StatusCode != http.StatusConflict || ev.Decision.Action != engine.ActionChallenge {
		t.Fatalf("expired: %d %+v", resp.StatusCode, ev.Decision)
	}

	// Another key (another worker without the shared key file) does not
	// accept this one's challenges.
	_, _, token := h.page("/guarded", browserHeaders)
	h.srv.SetChallengeKey([]byte("another key"))
	if _, ev := h.answer(browserHeaders, token, proof(token, 8, true)); ev.Decision.Reason != "challenge answer: not a challenge of ours" {
		t.Fatalf("other key: %+v", ev.Decision)
	}
	cross := map[string]string{"User-Agent": browserUA, "Sec-Fetch-Site": "cross-site"}
	if resp, ev := h.answer(cross, token, "1"); resp.StatusCode != http.StatusForbidden ||
		ev.Decision.Action != engine.ActionChallenge || ev.Decision.Reason != "challenge answer: sent from another site" {
		t.Fatalf("cross-site: %d %+v", resp.StatusCode, ev.Decision)
	}
	if _, ev := h.answer(browserHeaders, "x", "1"); ev.Decision.Reason != "challenge answer: not a challenge of ours" {
		t.Fatalf("garbage: %+v", ev.Decision)
	}
	if resp, ev := h.get(ChallengePath, browserHeaders); resp.StatusCode != http.StatusMethodNotAllowed || h.hits.Load() != 0 {
		t.Fatalf("GET answer path: %d %+v", resp.StatusCode, ev.Decision)
	}
}

func TestChallengeHead(t *testing.T) {
	h := challengeHarness(t)
	req, _ := http.NewRequest("HEAD", h.front.URL+"/guarded", nil)
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	resp, ev := h.do(h.front.Client(), req)
	if resp.StatusCode != http.StatusForbidden || ev.Decision.Action != engine.ActionChallenge {
		t.Fatalf("HEAD: %d %+v", resp.StatusCode, ev.Decision)
	}
}

func TestWithoutOwnCookies(t *testing.T) {
	got := withoutOwnCookies([]string{"a=1; tempeh_clearance=x; b=2", "tempeh_clearance=y; tempeh_visit=z", "c=3", "tempeh_other=4"}, "", clearanceCookie, visitorCookie)
	if strings.Join(got, "|") != "a=1; b=2|c=3|tempeh_other=4" {
		t.Fatalf("got %q", got)
	}
	// Configured names: those go, the defaults are someone else's cookies then.
	got = withoutOwnCookies([]string{"a=1; cf=x; tempeh_clearance=y", "sid=z", "sidx=1"}, "", "cf", "sid")
	if strings.Join(got, "|") != "a=1; tempeh_clearance=y|sidx=1" {
		t.Fatalf("configured names: got %q", got)
	}
	// A prefix: every cookie that starts with it goes, the name alone stays.
	got = withoutOwnCookies([]string{"room_a=1; room=2; roomy=3", "x=1; room_gone=2"}, "room_", "room")
	if strings.Join(got, "|") != "roomy=3|x=1" {
		t.Fatalf("prefix: got %q", got)
	}
}

func TestWantsPage(t *testing.T) {
	cases := []struct {
		method string
		hdr    map[string]string
		want   bool
	}{
		{"GET", map[string]string{"Accept": "text/html,application/xhtml+xml"}, true},
		{"GET", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "cors"}, false},
		{"GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Accept": "*/*"}, true},
		{"GET", map[string]string{"Accept": "*/*"}, false},
		{"POST", map[string]string{"Sec-Fetch-Mode": "navigate", "Accept": "text/html"}, false},
	}
	for _, c := range cases {
		r, _ := http.NewRequest(c.method, "/", nil)
		for k, v := range c.hdr {
			r.Header.Set(k, v)
		}
		if got := wantsPage(r); got != c.want {
			t.Errorf("%s %v: got %v", c.method, c.hdr, got)
		}
	}
}

// The blocked page goes to whatever the browser will show: a posted form,
// a document a service worker fetched; a script's fetch gets the line.
func TestShowsDocument(t *testing.T) {
	cases := []struct {
		method string
		hdr    map[string]string
		want   bool
	}{
		{"POST", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, true},
		{"GET", map[string]string{"Sec-Fetch-Mode": "same-origin", "Sec-Fetch-Dest": "document"}, true},
		{"GET", map[string]string{"Accept": "text/html"}, true},
		{"POST", map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Accept": "text/html"}, false},
		{"POST", map[string]string{"Content-Type": "application/json"}, false},
		{"GET", map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}, false},
	}
	for _, c := range cases {
		r, _ := http.NewRequest(c.method, "/", nil)
		for k, v := range c.hdr {
			r.Header.Set(k, v)
		}
		if got := showsDocument(r); got != c.want {
			t.Errorf("%s %v: got %v", c.method, c.hdr, got)
		}
	}
}

// The pages wear the theme of the request's host, and a browser that is
// blocked gets a page too.
func TestPages(t *testing.T) {
	dir := t.TempDir()
	rule := `rules:
  - id: test-challenge
    title: Guarded area
    when: req.path_normalized.startsWith("/guarded")
    action: challenge
  - id: test-block
    title: Closed area
    when: req.path_normalized.startsWith("/closed")
    action: block
`
	if err := os.WriteFile(filepath.Join(dir, "rules.yaml"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "policies: [../../policies, "+dir+"]\nchallenge: {difficulty: 8}\n"+
		"pages:\n  site_name: Example\n  texts: {blocked_title: Not here}\n"+
		"  links: [{text: Contact, url: \"mailto:help@example.com\"}]\n"+
		"  hosts: {shop.example.com: {site_name: Shop, texts: {title: Just a moment}}}\n")
	get := func(host, path string, hdr map[string]string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+path, nil)
		req.Host = host
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := h.front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	resp, body := get("shop.example.com", "/guarded", browserHeaders)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "<h1>Just a moment</h1>") ||
		!strings.Contains(body, "<span>Shop</span>") || !strings.Contains(body, `href="mailto:help@example.com"`) {
		t.Fatalf("shop challenge: %d\n%s", resp.StatusCode, body)
	}
	if _, body := get("www.example.com", "/guarded", browserHeaders); !strings.Contains(body, "<h1>Checking your browser</h1>") ||
		!strings.Contains(body, "<span>Example</span>") {
		t.Fatalf("default challenge:\n%s", body)
	}

	resp, body = get("www.example.com", "/closed", browserHeaders)
	csp := resp.Header.Get("Content-Security-Policy")
	if resp.StatusCode != http.StatusForbidden || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(body, "<h1>Not here</h1>") || strings.Contains(body, "<script") ||
		strings.Contains(csp, "script-src") || !strings.Contains(csp, "frame-ancestors 'none'") ||
		!strings.Contains(body, resp.Header.Get("X-Tempeh-Request-Id")) {
		t.Fatalf("blocked page: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	api := map[string]string{"User-Agent": browserUA, "Accept": "application/json", "Sec-Fetch-Mode": "cors"}
	if resp, body := get("www.example.com", "/closed", api); resp.StatusCode != http.StatusForbidden ||
		!strings.HasPrefix(body, "Request blocked.\nReference: ") {
		t.Fatalf("blocked api request: %d %q", resp.StatusCode, body)
	}
}

var refreshAttr = regexp.MustCompile(`content="(\d+); url=([^"]+)"`)

func TestWaitChallenge(t *testing.T) {
	h := guardedHarness(t, "challenge: {method: wait, wait: 1s}\n")
	noFollow := *h.front.Client()
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	get := func(path string, hdr map[string]string, cookies ...*http.Cookie) (*http.Response, events.Event, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, h.srv.Events.Recent(1, nil)[0], string(b)
	}
	refresh := func(body string) string {
		t.Helper()
		m := refreshAttr.FindStringSubmatch(body)
		if m == nil || m[1] != "1" {
			t.Fatalf("no refresh in the page:\n%s", body)
		}
		return strings.ReplaceAll(m[2], "&amp;", "&")
	}

	resp, _, body := get("/guarded/a?x=1", browserHeaders)
	if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "<script") ||
		strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src") {
		t.Fatalf("wait page: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	next := refresh(body)
	if !strings.HasPrefix(next, ChallengePath+"?wait=") || !strings.HasSuffix(next, "&to=%2Fguarded%2Fa%3Fx%3D1") {
		t.Fatalf("refresh to %q", next)
	}

	time.Sleep(1100 * time.Millisecond)
	resp, ev, _ := get(next, browserHeaders)
	var clearance *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == clearanceCookie {
			clearance = c
		}
	}
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/guarded/a?x=1" || clearance == nil ||
		ev.Decision.Action != engine.ActionAllow || h.srv.Counters.ChallengesSolved.Load() != 1 {
		t.Fatalf("waited: %d %v %+v", resp.StatusCode, resp.Header, ev.Decision)
	}
	if resp, ev, _ := get("/guarded/a?x=1", browserHeaders, clearance); resp.StatusCode != http.StatusOK || ev.Decision.Action != engine.ActionAllow {
		t.Fatalf("cleared: %d %+v", resp.StatusCode, ev.Decision)
	}

	// From another site: refused, without a block.
	cross := map[string]string{"User-Agent": browserUA, "Accept": "text/html", "Sec-Fetch-Site": "cross-site"}
	if resp, ev, _ := get(next, cross); resp.StatusCode != http.StatusForbidden || ev.Decision.Action != engine.ActionChallenge {
		t.Fatalf("cross-site answer: %d %+v", resp.StatusCode, ev.Decision)
	}

	// Another client, and one that did not wait, get no clearance.
	other := map[string]string{"User-Agent": browserUA + " Edg/141.0", "Accept": "text/html"}
	if resp, ev, _ := get(next, other); resp.StatusCode != http.StatusForbidden || ev.Decision.Reason != "challenge answer: issued to another client" {
		t.Fatalf("other client: %d %+v", resp.StatusCode, ev.Decision)
	}
	_, _, body = get("/guarded/b", browserHeaders)
	if resp, ev, _ := get(refresh(body), browserHeaders); resp.StatusCode != http.StatusForbidden || len(resp.Cookies()) != 0 ||
		ev.Decision.Reason != "challenge answer: came back before the wait was over" {
		t.Fatalf("too early: %d %+v", resp.StatusCode, ev.Decision)
	}
}

func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/a/b?c=1":          "/a/b?c=1",
		"":                  "/",
		"https://evil.test": "/",
		"//evil.test/x":     "/",
		`/\evil.test`:       "/",
		"/\t/evil.test":     "/",
		`/a\b`:              "/",
		"a/b":               "/",
	} {
		if got := localPath(in); got != want {
			t.Errorf("localPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEitherChallenge(t *testing.T) {
	h := guardedHarness(t, "challenge: {difficulty: 8, method: either}\n")
	req, _ := http.NewRequest("GET", h.front.URL+"/guarded", nil)
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	resp, err := h.front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	body := string(b)
	if resp.StatusCode != http.StatusForbidden || !tokenAttr.MatchString(body) || !strings.Contains(body, `<noscript><meta http-equiv="refresh"`) ||
		!strings.Contains(body, `<html lang="de">`) || !strings.Contains(body, "<h1>Browser wird geprüft</h1>") ||
		!strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src") {
		t.Fatalf("either page: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
}

func TestDifficultyFor(t *testing.T) {
	o := challengeOpts{difficulty: 16, maxDiff: 20, step: 20}
	for score, want := range map[int]int{-5: 16, 0: 16, 19: 16, 20: 17, 45: 18, 60: 19, 79: 19, 500: 20} {
		if got := o.difficultyFor(score); got != want {
			t.Errorf("score %d: %d bits, want %d", score, got, want)
		}
	}
	if (challengeOpts{difficulty: 16}).difficultyFor(80) != 16 {
		t.Error("a hand-made config without a step scales")
	}
}

// A riskier request works longer: its challenge asks for more zero bits,
// and an answer with the base difficulty's bits is refused.
func TestChallengeGrowsWithScore(t *testing.T) {
	dir := t.TempDir()
	rule := "rules:\n  - id: risky\n    when: req.path_normalized.startsWith(\"/guarded/risky\")\n    score: 45\n"
	if err := os.WriteFile(filepath.Join(dir, "risky.yaml"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	challenge := "rules:\n  - id: test-challenge\n    when: req.path_normalized.startsWith(\"/guarded\")\n    action: challenge\n"
	if err := os.WriteFile(filepath.Join(dir, "challenge.yaml"), []byte(challenge), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "policies: [../../policies, "+dir+"]\nchallenge: {difficulty: 4, max_difficulty: 10}\n")
	bits := func(token string) int {
		raw, _ := base64.RawURLEncoding.DecodeString(token)
		if len(raw) < 9 {
			return -1
		}
		return int(raw[8])
	}
	_, ev, token := h.page("/guarded/plain", browserHeaders)
	if bits(token) != 4 || strings.Contains(ev.Decision.Reason, "proof of work") {
		t.Fatalf("score 0: %d bits, %q", bits(token), ev.Decision.Reason)
	}
	_, ev, token = h.page("/guarded/risky", browserHeaders)
	if bits(token) != 6 || !strings.Contains(ev.Decision.Reason, "proof of work: 6 bits for score 45") {
		t.Fatalf("score 45: %d bits, %q", bits(token), ev.Decision.Reason)
	}
	// An answer with only the base difficulty's work is refused.
	weak := ""
	for n := 0; weak == ""; n++ {
		s := strconv.Itoa(n)
		if z := leadingZeros(sha256.Sum256([]byte(token + s))); z >= 4 && z < 6 {
			weak = s
		}
	}
	if resp, _ := h.answer(browserHeaders, token, weak); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an answer with 4 of 6 bits: %d", resp.StatusCode)
	}
	if resp, _ := h.answer(browserHeaders, token, proof(token, 6, true)); resp.StatusCode != http.StatusNoContent {
		t.Errorf("an answer with 6 bits: %d", resp.StatusCode)
	}
}

// tokenBits is the proof of work a challenge token asks for.
func tokenBits(token string) int {
	raw, _ := base64.RawURLEncoding.DecodeString(token)
	if len(raw) < 9 {
		return -1
	}
	return int(raw[8] & 0x7f)
}

// cleanChecks are the browser checks a real browser with this User-Agent
// and Accept-Language sends: nothing of automation, and all of it agreeing
// with the headers.
func cleanChecks(ua, acceptLanguage string) string {
	os := classify.UAOS(ua)
	platform, hints := map[string]string{"windows": "Win32", "darwin": "MacIntel", "linux": "Linux x86_64"}[os],
		map[string]string{"windows": "Windows", "darwin": "macOS", "linux": "Linux"}[os]
	lang := firstAccepted(acceptLanguage)
	if lang == "" {
		lang = "en-US"
	}
	f := map[string]any{"wd": false, "ua": ua, "pf": platform, "lg": []string{lang}, "ch": true, "gl": "ANGLE (Intel, Intel(R) UHD Graphics 620)", "au": []string{}}
	if strings.Contains(strings.ToLower(ua), "chrome/") {
		f["uad"] = map[string]any{"b": []string{"Chromium", "Google Chrome", "Not_A Brand"}, "p": hints, "m": false}
	}
	b, _ := json.Marshal(f)
	return string(b)
}

// Configured cookie names: the clearance and the visitor cookie are set,
// read and kept from the upstream under them, and the default names mean
// nothing to tempeh then.
func TestCookieNames(t *testing.T) {
	h := guardedHarness(t, "challenge: {difficulty: 8, cookie: clr}\nvisitor_cookie: {name: vis}\n")

	_, _, token := h.page("/guarded/a", browserHeaders)
	resp, _ := h.answer(browserHeaders, token, proof(token, 8, true))
	var clearance *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == clearanceCookie {
			t.Fatal("the clearance was set under the default name")
		}
		if c.Name == "clr" {
			clearance = c
		}
	}
	if clearance == nil {
		t.Fatalf("no clearance named clr: %v", resp.Header.Values("Set-Cookie"))
	}

	// Under the default name the clearance counts for nothing.
	if resp, ev, _ := h.page("/guarded/a", browserHeaders, &http.Cookie{Name: clearanceCookie, Value: clearance.Value}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("clearance under the default name: %d %+v", resp.StatusCode, ev.Decision)
	}

	// Under its name it clears, and the upstream sees neither cookie.
	resp, ev, _ := h.page("/guarded/a", browserHeaders, clearance, &http.Cookie{Name: visitorCookie, Value: "x"}, &http.Cookie{Name: "app", Value: "1"})
	if resp.StatusCode != http.StatusOK || ev.Decision.Action != engine.ActionAllow {
		t.Fatalf("cleared: %d %+v", resp.StatusCode, ev.Decision)
	}
	if got := h.lastHdr.Get("Cookie"); got != visitorCookie+"=x; app=1" {
		t.Fatalf("upstream got Cookie %q", got)
	}
	var visit *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == visitorCookie {
			t.Fatal("the visitor cookie was set under the default name")
		}
		if c.Name == "vis" {
			visit = c
		}
	}
	if visit == nil {
		t.Fatalf("no visitor cookie named vis: %v", resp.Header.Values("Set-Cookie"))
	}
	if _, ev, _ = h.page("/guarded/a", browserHeaders, clearance, visit); !ev.Request.Client.Returning {
		t.Fatal("the visitor cookie under its configured name did not count")
	}
	if got := h.lastHdr.Get("Cookie"); got != "" {
		t.Fatalf("upstream got Cookie %q", got)
	}
}
