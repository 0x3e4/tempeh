// Package classify derives client properties from the User-Agent, the TLS
// handshake and the header set: what the client claims to be, which
// category of traffic it belongs to and whether the claims are consistent.
package classify

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/0x3e4/tempeh/internal/engine"
)

// Categories of clients.
const (
	Browser      = "browser"
	SearchEngine = "search_engine"
	AICrawler    = "ai_crawler"   // collects training data
	AIAssistant  = "ai_assistant" // fetches pages on behalf of a user / AI search
	SEO          = "seo"
	Monitoring   = "monitoring"
	Scanner      = "scanner"
	Tool         = "tool" // HTTP libraries and command-line clients
	Unknown      = "unknown"
)

type botSig struct {
	token    string // lowercase substring of the User-Agent
	name     string
	category string
}

// bots is matched in order; the first hit wins. These are self-declared
// names: anyone can send them, so treat the category as a claim. Verifying
// claims (reverse DNS, published IP ranges, Web Bot Auth signatures) is a
// separate signal.
var bots = []botSig{
	{"gptbot", "GPTBot", AICrawler},
	{"claudebot", "ClaudeBot", AICrawler},
	{"anthropic-ai", "anthropic-ai", AICrawler},
	{"ccbot", "CCBot", AICrawler},
	{"bytespider", "Bytespider", AICrawler},
	{"meta-externalagent", "Meta-ExternalAgent", AICrawler},
	{"amazonbot", "Amazonbot", AICrawler},
	{"applebot-extended", "Applebot-Extended", AICrawler},
	{"cohere-ai", "cohere-ai", AICrawler},
	{"diffbot", "Diffbot", AICrawler},
	{"omgili", "omgili", AICrawler},
	{"timpibot", "Timpibot", AICrawler},
	{"chatgpt-user", "ChatGPT-User", AIAssistant},
	{"oai-searchbot", "OAI-SearchBot", AIAssistant},
	{"claude-user", "Claude-User", AIAssistant},
	{"claude-searchbot", "Claude-SearchBot", AIAssistant},
	{"perplexitybot", "PerplexityBot", AIAssistant},
	{"perplexity-user", "Perplexity-User", AIAssistant},
	{"meta-externalfetcher", "Meta-ExternalFetcher", AIAssistant},
	{"mistralai-user", "MistralAI-User", AIAssistant},
	{"googlebot", "Googlebot", SearchEngine},
	{"bingbot", "Bingbot", SearchEngine},
	{"duckduckbot", "DuckDuckBot", SearchEngine},
	{"yandexbot", "YandexBot", SearchEngine},
	{"baiduspider", "Baiduspider", SearchEngine},
	{"applebot", "Applebot", SearchEngine},
	{"ahrefsbot", "AhrefsBot", SEO},
	{"semrushbot", "SemrushBot", SEO},
	{"mj12bot", "MJ12bot", SEO},
	{"dotbot", "DotBot", SEO},
	{"petalbot", "PetalBot", SEO},
	{"uptimerobot", "UptimeRobot", Monitoring},
	{"pingdom", "Pingdom", Monitoring},
	{"statuscake", "StatusCake", Monitoring},
	{"sqlmap", "sqlmap", Scanner},
	{"nikto", "Nikto", Scanner},
	{"nuclei", "Nuclei", Scanner},
	{"zgrab", "zgrab", Scanner},
	{"masscan", "masscan", Scanner},
	{"nmap", "Nmap", Scanner},
	{"gobuster", "gobuster", Scanner},
	{"feroxbuster", "feroxbuster", Scanner},
	{"fuzz faster u fool", "ffuf", Scanner},
	{"wpscan", "WPScan", Scanner},
	{"censysinspect", "CensysInspect", Scanner},
	{"curl/", "curl", Tool},
	{"wget/", "Wget", Tool},
	{"python-requests", "python-requests", Tool},
	{"python-urllib", "python-urllib", Tool},
	{"aiohttp", "aiohttp", Tool},
	{"httpx", "httpx", Tool},
	{"go-http-client", "Go-http-client", Tool},
	{"okhttp", "okhttp", Tool},
	{"java/", "Java", Tool},
	{"apache-httpclient", "Apache-HttpClient", Tool},
	{"node-fetch", "node-fetch", Tool},
	{"axios", "axios", Tool},
	{"undici", "undici", Tool},
	{"libwww-perl", "libwww-perl", Tool},
	{"scrapy", "Scrapy", Tool},
	{"headlesschrome", "HeadlessChrome", Tool},
	{"phantomjs", "PhantomJS", Tool},
}

// Family returns the browser family a User-Agent claims, or "".
func Family(ua string) string {
	l := strings.ToLower(ua)
	if !strings.HasPrefix(l, "mozilla/") {
		return ""
	}
	switch {
	case strings.Contains(l, "edg/"):
		return "edge"
	case strings.Contains(l, "opr/"):
		return "opera"
	case strings.Contains(l, "firefox/"):
		return "firefox"
	case strings.Contains(l, "chrome/") || strings.Contains(l, "crios/"):
		return "chrome"
	case strings.Contains(l, "safari/"):
		return "safari"
	}
	return ""
}

// Verifier confirms that a request claiming to come from a crawler really
// does (see the verify package). It may be nil.
type Verifier interface {
	Verify(bot, ip string) bool
}

// priority decides between several bot names in one User-Agent. A scanner
// or HTTP-library token is stronger evidence than a crawler name, which is
// trivially appended ("python-requests/2.32 Googlebot").
func priority(category string) int {
	switch category {
	case Scanner:
		return 2
	case Tool:
		return 1
	}
	return 0
}

// Apply fills r.Client with the classification of the request.
func Apply(r *engine.Request, v Verifier) {
	ua := r.Header("user-agent")
	l := strings.ToLower(ua)
	c := &r.Client
	c.HeaderHash = HeaderHash(r.Headers)
	c.Category = Unknown

	var bot *botSig
	for i := range bots {
		b := &bots[i]
		if strings.Contains(l, b.token) && (bot == nil || priority(b.category) > priority(bot.category)) {
			bot = b
		}
	}
	fam := Family(ua)
	switch {
	case bot != nil:
		c.Bot, c.Category, c.UAFamily = bot.name, bot.category, strings.ToLower(bot.name)
		if v != nil && priority(bot.category) == 0 {
			c.BotVerified = v.Verify(bot.name, r.ClientIP)
		}
	case fam != "":
		c.UAFamily, c.Category = fam, Browser
	case ua == "":
		c.UAFamily = "none"
	default:
		c.UAFamily = "other"
	}
	// A browser-style User-Agent is held to browser standards unless the
	// crawler it names was verified: naming a crawler must not be a way
	// around the consistency checks.
	c.ClaimsBrowser = fam != "" && !c.BotVerified
	c.UATLSMismatch = mismatch(r, fam)
}

// mismatch flags a User-Agent claiming a mainstream browser over a TLS
// handshake no such browser would produce. Current Chromium-based browsers
// and Safari send GREASE values; all mainstream browsers offer HTTP/2 via
// ALPN. A Python or Go client copying a Chrome User-Agent fails both.
func mismatch(r *engine.Request, fam string) bool {
	if !r.Client.ClaimsBrowser || !r.TLS.Present {
		return false
	}
	if r.TLS.JA4 == "" {
		// TLS was terminated here but no ClientHello could be parsed:
		// browsers never produce that.
		return r.TLS.Source == "edge"
	}
	if r.TLS.ALPN != "h2" {
		return true
	}
	if r.TLS.Source != "edge" {
		return false // GREASE is unknown for fingerprints from a proxy header
	}
	switch fam {
	case "chrome", "edge", "opera", "safari":
		return !r.TLS.GREASE
	}
	return false
}

// HeaderHash fingerprints which headers a client sends (not their values).
// Go's HTTP server does not preserve header order, so this is the sorted
// set of names; still distinctive between browsers, libraries and scripts.
func HeaderHash(h map[string]string) string {
	names := make([]string, 0, len(h))
	for k := range h {
		if k == "cookie" || k == "referer" {
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	sum := sha256.Sum256([]byte(strings.Join(names, ",")))
	return hex.EncodeToString(sum[:6])
}
