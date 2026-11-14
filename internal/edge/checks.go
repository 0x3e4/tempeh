package edge

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/engine"
)

// The browser checks of the proof of work. The challenge page measures what
// a browser under automation tends to give away and sends it with the
// answer. All of it comes from the client, so a finding is evidence of
// automation, never proof of a person: clean findings earn nothing, and a
// framework that hides itself has to make its page agree with its
// headers. What is measured stays off what privacy browsers change on
// purpose (canvas and audio, the time zone, plugins), so Tor Browser,
// Mullvad Browser, Brave and Firefox with resistFingerprinting pass as
// themselves.

// browserFindings are what the challenge page measured (page.html sends
// them as JSON in the answer's checks field).
type browserFindings struct {
	WebDriver bool     `json:"wd"`
	UA        string   `json:"ua"`
	Platform  string   `json:"pf"`
	Languages []string `json:"lg"`
	UAData    *struct {
		Brands   []string `json:"b"`
		Platform string   `json:"p"`
		Mobile   bool     `json:"m"`
	} `json:"uad"`
	Chrome     bool     `json:"ch"`
	Renderer   string   `json:"gl"`
	Automation []string `json:"au"`
}

// Findings of the checks: automation refuses the answer, the others ask for
// a second, harder proof of work.
const (
	findWebDriver  = "navigator.webdriver is set (WebDriver, Playwright or Puppeteer)"
	findHeadless   = "a headless Chrome"
	findAutomation = "objects of an automation tool on the page"

	findMissing      = "the page's checks did not come back"
	findUA           = "the page's user agent differs from the request's"
	findNoHints      = "a Chromium browser without User-Agent Client Hints"
	findHintsOS      = "its client hints name another operating system than its user agent"
	findPlatformOS   = "navigator.platform names another operating system than its user agent"
	findNoLanguages  = "no languages"
	findLanguage     = "its first language is not the first of Accept-Language"
	findSoftwareGL   = "software rendering, no GPU (SwiftShader, llvmpipe)"
	findNoChromeProp = "a Chrome user agent without window.chrome"
)

// maxFindings bounds what the checks field may hold.
const maxFindings = 2 << 10

var automationName = regexp.MustCompile(`^[@$A-Za-z_][\w$]{0,63}$`)

// judgeBrowser reads what the challenge page measured for req and says
// what tells automation (the answer is refused) and what does not add up
// (a harder proof of work). raw is the checks field; "" or something that
// does not read counts as missing: tempeh's page always sends it.
func judgeBrowser(req *engine.Request, raw string) (automation, odd []string) {
	var f browserFindings
	if raw == "" || len(raw) > maxFindings || json.Unmarshal([]byte(raw), &f) != nil {
		return nil, []string{findMissing}
	}
	ua := req.Headers["user-agent"]
	lua, ljs := strings.ToLower(ua), strings.ToLower(f.UA)

	// Automation: what only a driven browser shows.
	if f.WebDriver {
		automation = append(automation, findWebDriver)
	}
	headless := strings.Contains(ljs, "headlesschrome") || strings.Contains(lua, "headlesschrome")
	if f.UAData != nil && slices.ContainsFunc(f.UAData.Brands, func(b string) bool { return strings.EqualFold(b, "HeadlessChrome") }) {
		headless = true
	}
	if headless {
		automation = append(automation, findHeadless)
	}
	var tools []string
	for _, n := range f.Automation {
		if automationName.MatchString(n) && len(tools) < 4 {
			tools = append(tools, n)
		}
	}
	if len(tools) > 0 {
		automation = append(automation, findAutomation+": "+strings.Join(tools, ", "))
	}

	// What does not add up between the page and the request.
	if f.UA != ua {
		odd = append(odd, findUA)
	}
	fam := classify.Family(ua)
	chromium := (fam == "chrome" || fam == "edge" || fam == "opera") && !strings.Contains(lua, "crios/") && !strings.Contains(lua, "; wv)")
	// Client Hints: Chromium 90 and later, on secure pages only.
	if chromium && req.Scheme == "https" && chromeVersion(lua) >= 90 && f.UAData == nil {
		odd = append(odd, findNoHints)
	}
	uaOS := classify.UAOS(ua)
	if f.UAData != nil && uaOS != "" {
		if os := hintsOS(f.UAData.Platform); os != "" && os != uaOS {
			odd = append(odd, findHintsOS)
		}
	}
	if os := platformOS(f.Platform); os != "" && uaOS != "" && os != uaOS {
		odd = append(odd, findPlatformOS)
	}
	if accept := req.Headers["accept-language"]; accept != "" {
		switch {
		case len(f.Languages) == 0:
			odd = append(odd, findNoLanguages)
		case baseLang(f.Languages[0]) != baseLang(firstAccepted(accept)):
			odd = append(odd, findLanguage)
		}
	}
	if r := strings.ToLower(f.Renderer); strings.Contains(r, "swiftshader") || strings.Contains(r, "llvmpipe") || strings.Contains(r, "softpipe") {
		odd = append(odd, findSoftwareGL)
	}
	if chromium && fam == "chrome" && !f.Chrome {
		odd = append(odd, findNoChromeProp)
	}
	return automation, odd
}

// chromeVersion is the major version after Chrome/ in a lowercased
// User-Agent, or 0.
func chromeVersion(lua string) int {
	_, rest, ok := strings.Cut(lua, "chrome/")
	if !ok {
		return 0
	}
	v, _, _ := strings.Cut(rest, ".")
	n, _ := strconv.Atoi(v)
	return n
}

// hintsOS is the operating system of User-Agent Client Hints' platform.
func hintsOS(p string) string {
	switch strings.ToLower(p) {
	case "windows":
		return "windows"
	case "macos", "ios":
		return "darwin"
	case "linux", "android", "chrome os", "chromium os":
		return "linux"
	}
	return ""
}

// platformOS is the operating system of navigator.platform.
func platformOS(p string) string {
	l := strings.ToLower(p)
	switch {
	case strings.HasPrefix(l, "win"):
		return "windows"
	case strings.HasPrefix(l, "mac") || strings.HasPrefix(l, "iphone") || strings.HasPrefix(l, "ipad") || strings.HasPrefix(l, "ipod"):
		return "darwin"
	case strings.HasPrefix(l, "linux") || strings.HasPrefix(l, "android"):
		return "linux"
	}
	return ""
}

// firstAccepted is the first language of an Accept-Language header.
func firstAccepted(h string) string {
	first, _, _ := strings.Cut(h, ",")
	first, _, _ = strings.Cut(first, ";")
	return strings.TrimSpace(first)
}

// baseLang is a language tag without its region: "de-AT" is "de".
func baseLang(tag string) string {
	b, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(tag)), "-")
	b, _, _ = strings.Cut(b, "_")
	return b
}
