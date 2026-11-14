package edge

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// What the challenge page measures, judged against the request: browsers as
// they are (privacy browsers included) pass, automation is named, and what
// does not add up asks for more work.
func TestJudgeBrowser(t *testing.T) {
	const (
		chromeWin = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
		torUA     = "Mozilla/5.0 (Windows NT 10.0; rv:140.0) Gecko/20100101 Firefox/140.0"
		safariIOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6 Mobile/15E148 Safari/604.1"
		webview   = "Mozilla/5.0 (Linux; Android 14; Pixel 8; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/141.0.0.0 Mobile Safari/537.36"
		headless  = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/141.0.0.0 Safari/537.36"
	)
	chromeHints := map[string]any{"b": []string{"Chromium", "Google Chrome", "Not_A Brand"}, "p": "Windows", "m": false}
	js := func(m map[string]any) string { b, _ := json.Marshal(m); return string(b) }
	req := func(ua, lang, scheme string) *engine.Request {
		r := &engine.Request{Scheme: scheme, Headers: map[string]string{"user-agent": ua}}
		if lang != "" {
			r.Headers["accept-language"] = lang
		}
		return r
	}
	for _, tc := range []struct {
		name       string
		req        *engine.Request
		raw        string
		automation []string
		odd        []string
	}{
		{"chrome as it is", req(chromeWin, "de-AT,de;q=0.9,en;q=0.8", "https"),
			js(map[string]any{"wd": false, "ua": chromeWin, "pf": "Win32", "lg": []string{"de-AT", "de"}, "uad": chromeHints, "ch": true, "gl": "ANGLE (NVIDIA)"}), nil, nil},
		{"tor browser", req(torUA, "en-US,en;q=0.5", "https"),
			js(map[string]any{"wd": false, "ua": torUA, "pf": "Win32", "lg": []string{"en-US", "en"}, "gl": "Mozilla"}), nil, nil},
		{"safari on ios", req(safariIOS, "de-DE,de;q=0.9", "https"),
			js(map[string]any{"ua": safariIOS, "pf": "iPhone", "lg": []string{"de-DE"}, "gl": "Apple GPU"}), nil, nil},
		{"android webview has no window.chrome", req(webview, "en-US", "https"),
			js(map[string]any{"ua": webview, "pf": "Linux armv8l", "lg": []string{"en-US"}, "ch": false,
				"uad": map[string]any{"b": []string{"Android WebView"}, "p": "Android", "m": true}}), nil, nil},
		{"chrome over plain http has no client hints", req(chromeWin, "en", "http"),
			js(map[string]any{"ua": chromeWin, "pf": "Win32", "lg": []string{"en"}, "ch": true}), nil, nil},

		{"webdriver", req(chromeWin, "en", "https"),
			js(map[string]any{"wd": true, "ua": chromeWin, "pf": "Win32", "lg": []string{"en"}, "uad": chromeHints, "ch": true}),
			[]string{findWebDriver}, nil},
		{"headless in the user agent", req(headless, "en", "https"),
			js(map[string]any{"ua": headless, "pf": "Linux x86_64", "lg": []string{"en"}, "ch": true,
				"uad": map[string]any{"b": []string{"HeadlessChrome"}, "p": "Linux"}, "gl": "Google SwiftShader"}),
			[]string{findHeadless}, []string{findSoftwareGL}},
		{"headless hidden in the header, not in the hints", req(chromeWin, "en", "https"),
			js(map[string]any{"ua": chromeWin, "pf": "Win32", "lg": []string{"en"}, "ch": true,
				"uad": map[string]any{"b": []string{"HeadlessChrome", "Chromium"}, "p": "Windows"}}),
			[]string{findHeadless}, nil},
		{"chromedriver and playwright objects", req(chromeWin, "en", "https"),
			js(map[string]any{"ua": chromeWin, "pf": "Win32", "lg": []string{"en"}, "uad": chromeHints, "ch": true,
				"au": []string{"cdc_adoQpoasnfa76pfcZLmcfl_Array", "__playwright__binding__", "bad name with spaces"}}),
			[]string{findAutomation + ": cdc_adoQpoasnfa76pfcZLmcfl_Array, __playwright__binding__"}, nil},

		{"user agent only in the header", req(chromeWin, "en", "https"),
			js(map[string]any{"ua": headless, "pf": "Win32", "lg": []string{"en"}, "uad": chromeHints, "ch": true}),
			[]string{findHeadless}, []string{findUA}},
		{"no client hints over https", req(chromeWin, "en", "https"),
			js(map[string]any{"ua": chromeWin, "pf": "Win32", "lg": []string{"en"}, "ch": true}), nil, []string{findNoHints}},
		{"hints and platform name linux, the user agent windows", req(chromeWin, "en", "https"),
			js(map[string]any{"ua": chromeWin, "pf": "Linux x86_64", "lg": []string{"en"}, "ch": true,
				"uad": map[string]any{"b": []string{"Chromium"}, "p": "Linux"}}), nil, []string{findHintsOS, findPlatformOS}},
		{"no languages", req(chromeWin, "de-AT,de", "https"),
			js(map[string]any{"ua": chromeWin, "pf": "Win32", "lg": []string{}, "uad": chromeHints, "ch": true}), nil, []string{findNoLanguages}},
		{"first language differs", req(chromeWin, "de-AT,de", "https"),
			js(map[string]any{"ua": chromeWin, "pf": "Win32", "lg": []string{"en-US"}, "uad": chromeHints, "ch": true}), nil, []string{findLanguage}},
		{"chrome without window.chrome", req(chromeWin, "en", "https"),
			js(map[string]any{"ua": chromeWin, "pf": "Win32", "lg": []string{"en"}, "uad": chromeHints, "ch": false}), nil, []string{findNoChromeProp}},
		{"nothing sent", req(chromeWin, "en", "https"), "", nil, []string{findMissing}},
		{"not JSON", req(chromeWin, "en", "https"), "{wd:", nil, []string{findMissing}},
		{"too large", req(chromeWin, "en", "https"), `{"ua":"` + strings.Repeat("x", 3000) + `"}`, nil, []string{findMissing}},
	} {
		automation, odd := judgeBrowser(tc.req, tc.raw)
		if !slices.Equal(automation, tc.automation) || !slices.Equal(odd, tc.odd) {
			t.Errorf("%s:\n automation %q, want %q\n odd %q, want %q", tc.name, automation, tc.automation, odd, tc.odd)
		}
	}
}

// findingsFor are the clean findings of browserHeaders, changed by edit.
func findingsFor(edit func(map[string]any)) string {
	var f map[string]any
	_ = json.Unmarshal([]byte(cleanChecks(browserHeaders["User-Agent"], browserHeaders["Accept-Language"])), &f)
	edit(f)
	b, _ := json.Marshal(f)
	return string(b)
}

// postAnswer sends an answer with findings and returns the response, its
// body and the decision.
func postAnswer(t *testing.T, h *harness, token, nonce, checks string) (*http.Response, string, events.Event) {
	t.Helper()
	form := url.Values{"token": {token}, "nonce": {nonce}, "checks": {checks}}
	req, _ := http.NewRequest("POST", h.front.URL+ChallengePath, strings.NewReader(form.Encode()))
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := h.front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b), h.srv.Events.Recent(1, nil)[0]
}

func hasMatch(ev events.Event, rule string, mode engine.Mode) bool {
	return slices.ContainsFunc(ev.Decision.Matches, func(m engine.Match) bool { return m.Rule == rule && m.Mode == mode })
}

// harderRoundOf is the second round a 428 hands out.
type harderRoundOf struct {
	Token      string `json:"token"`
	Difficulty int    `json:"difficulty"`
}

// freshToken is a challenge for a client that has not been refused yet.
func freshToken(t *testing.T, yaml string) (*harness, string) {
	t.Helper()
	h := guardedHarness(t, yaml)
	resp, _, token := h.page("/guarded/a", browserHeaders)
	if resp.StatusCode != http.StatusForbidden || token == "" {
		t.Fatalf("challenge: %d", resp.StatusCode)
	}
	return h, token
}

var (
	webdriverFindings = findingsFor(func(f map[string]any) { f["wd"] = true })
	oddFindings       = findingsFor(func(f map[string]any) { f["lg"] = []string{"fr-FR"} })
)

// Automation is refused, like a wrong answer.
func TestBrowserChecksRefuseAutomation(t *testing.T) {
	h, token := freshToken(t, "challenge: {difficulty: 8}\n")
	resp, _, ev := postAnswer(t, h, token, proof(token, tokenBits(token), true), webdriverFindings)
	if resp.StatusCode != 403 || ev.Decision.Action != engine.ActionBlock || !strings.Contains(ev.Decision.Reason, findWebDriver) ||
		!hasMatch(ev, "challenge.automation", engine.ModeEnforce) || h.srv.Counters.ChallengesAutomated.Load() != 1 ||
		h.srv.Counters.ChallengesFailed.Load() != 1 {
		t.Fatalf("webdriver: %d %+v", resp.StatusCode, ev.Decision)
	}
}

// What does not add up gets a second proof of work, four bits harder; it
// counts once done, and is not asked for a third time.
func TestBrowserChecksHarderRound(t *testing.T) {
	h, token := freshToken(t, "challenge: {difficulty: 8}\n")
	bits := tokenBits(token)
	resp, body, ev := postAnswer(t, h, token, proof(token, bits, true), oddFindings)
	var next harderRoundOf
	if resp.StatusCode != http.StatusPreconditionRequired || json.Unmarshal([]byte(body), &next) != nil || next.Difficulty != bits+4 ||
		tokenBits(next.Token) != bits+4 || ev.Decision.Action != engine.ActionChallenge || !hasMatch(ev, "challenge.checks", engine.ModeEnforce) ||
		h.srv.Counters.ChallengesHarder.Load() != 1 || h.srv.Counters.ChallengesFailed.Load() != 0 {
		t.Fatalf("odd: %d %s %+v", resp.StatusCode, body, ev.Decision)
	}
	resp, _, ev = postAnswer(t, h, next.Token, proof(next.Token, next.Difficulty, true), oddFindings)
	if resp.StatusCode != http.StatusNoContent || ev.Decision.Action != engine.ActionAllow || !hasMatch(ev, "challenge.checks", engine.ModeEnforce) {
		t.Fatalf("second round: %d %+v", resp.StatusCode, ev.Decision)
	}
	var clearance bool
	for _, c := range resp.Cookies() {
		clearance = clearance || c.Name == clearanceCookie
	}
	if !clearance || h.srv.Counters.ChallengesHarder.Load() != 1 {
		t.Fatalf("no clearance after the second round, or a third asked for")
	}
}

// The second round takes the harder work, and still refuses automation.
func TestBrowserChecksSecondRoundIsHarder(t *testing.T) {
	h, token := freshToken(t, "challenge: {difficulty: 8}\n")
	_, body, _ := postAnswer(t, h, token, proof(token, tokenBits(token), true), oddFindings)
	var next harderRoundOf
	_ = json.Unmarshal([]byte(body), &next)
	if resp, _, ev := postAnswer(t, h, next.Token, proof(next.Token, next.Difficulty, false), oddFindings); resp.StatusCode != 403 ||
		!strings.Contains(ev.Decision.Reason, "wrong proof of work") {
		t.Fatalf("too little work for the second round: %d %s", resp.StatusCode, ev.Decision.Reason)
	}

	h, token = freshToken(t, "challenge: {difficulty: 8}\n")
	_, body, _ = postAnswer(t, h, token, proof(token, tokenBits(token), true), oddFindings)
	_ = json.Unmarshal([]byte(body), &next)
	if resp, _, ev := postAnswer(t, h, next.Token, proof(next.Token, next.Difficulty, true), webdriverFindings); resp.StatusCode != 403 ||
		ev.Decision.Action != engine.ActionBlock {
		t.Fatalf("automation in the second round: %d %+v", resp.StatusCode, ev.Decision)
	}
}

// A solver of its own, which sends no findings, gets the harder round.
func TestBrowserChecksMissing(t *testing.T) {
	h, token := freshToken(t, "challenge: {difficulty: 8}\n")
	if resp, _, ev := postAnswer(t, h, token, proof(token, tokenBits(token), true), ""); resp.StatusCode != http.StatusPreconditionRequired ||
		!strings.Contains(ev.Decision.Reason, findMissing) {
		t.Fatalf("no findings: %d %s", resp.StatusCode, ev.Decision.Reason)
	}
}

// Shadow: the answer counts, the trace says what would have happened.
func TestBrowserChecksShadow(t *testing.T) {
	h, token := freshToken(t, "challenge: {difficulty: 8, checks: shadow}\n")
	resp, _, ev := postAnswer(t, h, token, proof(token, tokenBits(token), true), webdriverFindings)
	if resp.StatusCode != http.StatusNoContent || ev.Decision.Action != engine.ActionAllow || ev.Decision.ShadowAction != engine.ActionBlock ||
		!hasMatch(ev, "challenge.automation", engine.ModeShadow) || h.srv.Counters.ChallengesAutomated.Load() != 0 {
		t.Fatalf("shadow, automation: %d %+v", resp.StatusCode, ev.Decision)
	}
	h, token = freshToken(t, "challenge: {difficulty: 8, checks: shadow}\n")
	resp, _, ev = postAnswer(t, h, token, proof(token, tokenBits(token), true), oddFindings)
	if resp.StatusCode != http.StatusNoContent || ev.Decision.ShadowAction != engine.ActionChallenge || !hasMatch(ev, "challenge.checks", engine.ModeShadow) {
		t.Fatalf("shadow, odd: %d %+v", resp.StatusCode, ev.Decision)
	}
}

// Off: the page measures nothing, and nothing is asked of the answer; on,
// the page measures.
func TestBrowserChecksOff(t *testing.T) {
	h, token := freshToken(t, "challenge: {difficulty: 8, checks: off}\n")
	if strings.Contains(pageOf(t, h), `data-checks="1"`) {
		t.Fatal("the page measures with checks: off")
	}
	if resp, _, _ := postAnswer(t, h, token, proof(token, tokenBits(token), true), ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("off: %d", resp.StatusCode)
	}
	on, _ := freshToken(t, "challenge: {difficulty: 8}\n")
	if !strings.Contains(pageOf(t, on), `data-checks="1"`) {
		t.Fatal("the page does not measure with checks on")
	}
}

// pageOf fetches the challenge page's HTML.
func pageOf(t *testing.T, h *harness) string {
	t.Helper()
	req, _ := http.NewRequest("GET", h.front.URL+"/guarded/a", nil)
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	r, err := h.front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}
