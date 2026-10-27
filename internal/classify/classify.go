// Package classify derives client properties from the User-Agent, the TLS
// handshake and the header set: what the client claims to be, which
// category of traffic it belongs to and whether the claims are consistent.
package classify

import (
	"cmp"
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
	AIAgent      = "ai_agent"     // a browser an AI drives for a user, identified by its signature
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
	operator string
	purpose  string // AI clients: training, search or user
}

// bots is matched in order; the first hit wins. These are self-declared
// names: anyone can send them, so treat the category as a claim. Verifying
// claims (reverse DNS, published IP ranges, Web Bot Auth signatures) is a
// separate signal.
var bots = []botSig{
	{"gptbot", "GPTBot", AICrawler, "openai", "training"},
	{"claudebot", "ClaudeBot", AICrawler, "anthropic", "training"},
	{"anthropic-ai", "anthropic-ai", AICrawler, "anthropic", "training"},
	{"ccbot", "CCBot", AICrawler, "commoncrawl", "training"},
	{"bytespider", "Bytespider", AICrawler, "bytedance", "training"},
	{"meta-externalagent", "Meta-ExternalAgent", AICrawler, "meta", "training"},
	{"amazonbot", "Amazonbot", AICrawler, "amazon", "training"},
	{"applebot-extended", "Applebot-Extended", AICrawler, "apple", "training"},
	{"cohere-ai", "cohere-ai", AICrawler, "cohere", "training"},
	{"diffbot", "Diffbot", AICrawler, "diffbot", "training"},
	{"omgili", "omgili", AICrawler, "webz", "training"},
	{"timpibot", "Timpibot", AICrawler, "timpi", "training"},
	{"chatgpt-user", "ChatGPT-User", AIAssistant, "openai", "user"},
	{"oai-searchbot", "OAI-SearchBot", AIAssistant, "openai", "search"},
	{"claude-user", "Claude-User", AIAssistant, "anthropic", "user"},
	{"claude-searchbot", "Claude-SearchBot", AIAssistant, "anthropic", "search"},
	{"perplexitybot", "PerplexityBot", AIAssistant, "perplexity", "search"},
	{"perplexity-user", "Perplexity-User", AIAssistant, "perplexity", "user"},
	{"meta-externalfetcher", "Meta-ExternalFetcher", AIAssistant, "meta", "user"},
	{"mistralai-user", "MistralAI-User", AIAssistant, "mistral", "user"},
	{"duckassistbot", "DuckAssistBot", AIAssistant, "duckduckgo", "search"},
	{"googlebot", "Googlebot", SearchEngine, "google", ""},
	{"bingbot", "Bingbot", SearchEngine, "microsoft", ""},
	{"duckduckbot", "DuckDuckBot", SearchEngine, "duckduckgo", ""},
	{"yandexbot", "YandexBot", SearchEngine, "yandex", ""},
	{"baiduspider", "Baiduspider", SearchEngine, "baidu", ""},
	{"applebot", "Applebot", SearchEngine, "apple", ""},
	{"ahrefsbot", "AhrefsBot", SEO, "ahrefs", ""},
	{"semrushbot", "SemrushBot", SEO, "semrush", ""},
	{"mj12bot", "MJ12bot", SEO, "majestic", ""},
	{"dotbot", "DotBot", SEO, "moz", ""},
	{"petalbot", "PetalBot", SEO, "huawei", ""},
	{"uptimerobot", "UptimeRobot", Monitoring, "", ""},
	{"pingdom", "Pingdom", Monitoring, "", ""},
	{"statuscake", "StatusCake", Monitoring, "", ""},
	{"sqlmap", "sqlmap", Scanner, "", ""},
	{"nikto", "Nikto", Scanner, "", ""},
	{"nuclei", "Nuclei", Scanner, "", ""},
	{"zgrab", "zgrab", Scanner, "", ""},
	{"masscan", "masscan", Scanner, "", ""},
	{"nmap", "Nmap", Scanner, "", ""},
	{"gobuster", "gobuster", Scanner, "", ""},
	{"feroxbuster", "feroxbuster", Scanner, "", ""},
	{"fuzz faster u fool", "ffuf", Scanner, "", ""},
	{"wpscan", "WPScan", Scanner, "", ""},
	{"censysinspect", "CensysInspect", Scanner, "", ""},
	{"curl/", "curl", Tool, "", ""},
	{"wget/", "Wget", Tool, "", ""},
	{"python-requests", "python-requests", Tool, "", ""},
	{"python-urllib", "python-urllib", Tool, "", ""},
	{"aiohttp", "aiohttp", Tool, "", ""},
	{"httpx", "httpx", Tool, "", ""},
	{"go-http-client", "Go-http-client", Tool, "", ""},
	{"okhttp", "okhttp", Tool, "", ""},
	{"java/", "Java", Tool, "", ""},
	{"apache-httpclient", "Apache-HttpClient", Tool, "", ""},
	{"node-fetch", "node-fetch", Tool, "", ""},
	{"axios", "axios", Tool, "", ""},
	{"undici", "undici", Tool, "", ""},
	{"libwww-perl", "libwww-perl", Tool, "", ""},
	{"scrapy", "Scrapy", Tool, "", ""},
	{"headlesschrome", "HeadlessChrome", Tool, "", ""},
	{"phantomjs", "PhantomJS", Tool, "", ""},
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

// Verifier confirms what a client claims (see the verify package). It may
// be nil.
type Verifier interface {
	// Bot reports how ip was confirmed as the named bot ("dns",
	// "ip_ranges"), or "" if it was not. known is false when there is no
	// way to check this bot, so "" proves nothing.
	Bot(bot, ip string) (by string, known bool)
	// Signature checks a Web Bot Auth signature and returns its agent.
	Signature(r *engine.Request) (Agent, bool)
}

// Agent is a signature agent tempeh knows (ai.web_bot_auth.agents).
type Agent struct {
	Origin   string // "https://chatgpt.com"
	Name     string
	Operator string
	Purpose  string // AI agents: agent, user, search or training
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
	// A valid signature says who is talking, whatever the User-Agent says
	// (ChatGPT agent sends a plain Chrome one).
	if v != nil {
		if a, ok := v.Signature(r); ok {
			c.SignatureAgent, c.Operator, c.AIPurpose = a.Origin, a.Operator, a.Purpose
			c.BotVerified, c.VerifiedBy, c.Verifiable = true, "signature", true
			switch {
			case bot != nil && bot.operator == a.Operator:
				c.Bot, c.Category, c.UAFamily = bot.name, bot.category, strings.ToLower(bot.name)
				c.AIPurpose = cmp.Or(a.Purpose, bot.purpose)
			default:
				c.Bot, c.Category, c.UAFamily = a.Name, agentCategory(a.Purpose), cmp.Or(fam, "other")
			}
			c.ClaimsBrowser, c.UATLSMismatch = false, false
			return
		}
	}
	switch {
	case bot != nil:
		c.Bot, c.Category, c.UAFamily = bot.name, bot.category, strings.ToLower(bot.name)
		c.Operator, c.AIPurpose = bot.operator, bot.purpose
		if v != nil && priority(bot.category) == 0 {
			c.VerifiedBy, c.Verifiable = v.Bot(bot.name, r.ClientIP)
			c.BotVerified = c.VerifiedBy != ""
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

// agentCategory is the category of a signed agent.
func agentCategory(purpose string) string {
	switch purpose {
	case "training":
		return AICrawler
	case "search", "user":
		return AIAssistant
	case "agent":
		return AIAgent
	}
	return Unknown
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
