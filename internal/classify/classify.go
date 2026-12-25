// Package classify derives client properties from the User-Agent, the TLS
// handshake and the header set: what the client claims to be, which
// category of traffic it belongs to and whether the claims are consistent.
package classify

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/fingerprint"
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
	// Bot reports how the client was confirmed as the named bot ("dns",
	// "ip_ranges"), or "" if it was not. known is false when there is no
	// way to check this bot, so "" proves nothing. refuted says the check
	// was made and the client is not the bot: a failed lookup is none.
	Bot(bot string, r *engine.Request) (by string, known, refuted bool)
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
			c.VerifiedBy, c.Verifiable, c.BotRefuted = v.Bot(bot.name, r)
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
	c.BrowserGaps = gaps(r, fam, l)
	c.UAOSMismatch = c.ClaimsBrowser && r.TCP.OS != "" && uaOS(l) != "" && uaOS(l) != r.TCP.OS
	c.UAH2Mismatch = c.ClaimsBrowser && h2Mismatch(r.HTTP2.PseudoOrder, fam, l)
	if r.TCP.Present && r.TLS.RTTms > 0 { // a round trip on a LAN can be well below a millisecond
		c.RTTGapms = max(math.Round((r.TLS.RTTms-r.TCP.RTTms)*10)/10, 0)
	}
}

// uaOS is the TCP stack family of the operating system a lowercased
// User-Agent names, as fingerprint.SYN.OS reports them: Android and
// ChromeOS are linux, macOS and iOS darwin.
// UAOS is the operating system a User-Agent names: windows, darwin (macOS,
// iOS), linux (Android, ChromeOS) or "" for none it knows.
func UAOS(ua string) string { return uaOS(strings.ToLower(ua)) }

func uaOS(lua string) string {
	switch {
	case strings.Contains(lua, "windows nt"):
		return "windows"
	case strings.Contains(lua, "iphone") || strings.Contains(lua, "ipad") || strings.Contains(lua, "ipod") ||
		strings.Contains(lua, "macintosh") || strings.Contains(lua, "mac os x"):
		return "darwin"
	case strings.Contains(lua, "android") || strings.Contains(lua, " cros ") || strings.Contains(lua, "linux"):
		return "linux"
	}
	return ""
}

// Gaps a request can show (ClientInfo.BrowserGaps).
const (
	GapSecFetch    = "sec-fetch"    // no Sec-Fetch-Site and Sec-Fetch-Mode
	GapBrotli      = "br"           // Accept-Encoding without br
	GapClientHints = "client-hints" // a Chromium browser without Sec-CH-UA
)

// gaps lists what every current version of the browser a User-Agent names
// sends over HTTPS and this request lacks. HTTP clients that copy a
// browser's User-Agent rarely copy these too. Versions older than the ones
// that send them (an iPhone stuck on iOS 15, say) are left alone, and so is
// plain HTTP, where browsers send none of them. With a WebSocket Chrome
// sends neither Sec-Fetch nor its client hints, only br, and what WebKit
// sends there is not known.
func gaps(r *engine.Request, fam, lua string) []string {
	if !r.Client.ClaimsBrowser || r.Scheme != "https" {
		return nil
	}
	socket := WebSocket(r)
	if socket && (fam == "safari" || onIOS(lua)) {
		return nil
	}
	chromium := fam == "chrome" || fam == "edge" || fam == "opera"
	var v int
	switch {
	case chromium:
		v = version(lua, "chrome/", "crios/")
	case fam == "firefox":
		v = version(lua, "firefox/")
	case fam == "safari":
		v = version(lua, "version/")
	}
	// Sec-Fetch: Chrome 76, Firefox 90, Safari 16.4; Sec-CH-UA: Chrome 89.
	if chromium && v < 90 || fam == "firefox" && v < 90 || fam == "safari" && v < 17 {
		return nil
	}
	var out []string
	if !socket && (r.Header("sec-fetch-site") == "" || r.Header("sec-fetch-mode") == "") {
		out = append(out, GapSecFetch)
	}
	if !hasToken(r.Header("accept-encoding"), "br") {
		out = append(out, GapBrotli)
	}
	// Chrome on iOS is Safari underneath and sends no client hints.
	if !socket && chromium && !strings.Contains(lua, "crios/") && r.Header("sec-ch-ua") == "" {
		out = append(out, GapClientHints)
	}
	return out
}

// version is the major version after the first of the markers found in a
// lowercased User-Agent, or 0.
func version(lua string, markers ...string) int {
	for _, m := range markers {
		i := strings.Index(lua, m)
		if i < 0 {
			continue
		}
		v := 0
		for _, c := range lua[i+len(m):] {
			if c < '0' || c > '9' || v > 10000 {
				break
			}
			v = v*10 + int(c-'0')
		}
		return v
	}
	return 0
}

// hasToken reports whether a comma-separated header value lists token,
// ignoring parameters such as ;q=.
func hasToken(v, token string) bool {
	for _, part := range strings.Split(v, ",") {
		name, _, _ := strings.Cut(part, ";")
		if strings.EqualFold(strings.TrimSpace(name), token) {
			return true
		}
	}
	return false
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
//
// Two of a browser's connections look different. A WebSocket's offers
// HTTP/1.1, so its ALPN says nothing. Over QUIC the protocol is HTTP/3, and
// there is no GREASE to go by: what Chromium offers there and Go's stack
// does not is certificate compression (0x001b). What WebKit offers over QUIC
// is not known here, so nothing is said of it.
func mismatch(r *engine.Request, fam string) bool {
	if !r.Client.ClaimsBrowser || !r.TLS.Present {
		return false
	}
	if r.TLS.JA4 == "" {
		// TLS was terminated here but no ClientHello could be parsed:
		// browsers never produce that.
		return r.TLS.Source == "edge"
	}
	quic := fingerprint.OverQUIC(r.TLS.JA4)
	switch {
	case quic && r.TLS.ALPN != "h3", !quic && r.TLS.ALPN != "h2" && !WebSocket(r):
		return true
	}
	if r.TLS.Source != "edge" {
		return false // GREASE is unknown for fingerprints from a proxy header
	}
	lua := strings.ToLower(r.Headers["user-agent"])
	switch fam {
	case "chrome", "edge", "opera", "safari":
		if quic {
			return fam != "safari" && !onIOS(lua) && lacksExtension(r.TLS.JA4R, "001b")
		}
		return !r.TLS.GREASE
	case "firefox":
		// Firefox sends no GREASE, but NSS (Firefox and its forks, on
		// Android too) has offered record_size_limit (0x001c) since
		// Firefox 65, which Go's crypto/tls, OpenSSL (curl, Python) and
		// rustls do not: a Firefox User-Agent over another stack, as an
		// agent framework's Go gateway re-sends it. Not on iOS, where
		// Firefox is WebKit. Without the raw hello, nothing is said.
		return !onIOS(lua) && lacksExtension(r.TLS.JA4R, "001c")
	}
	return false
}

// onIOS reports whether a lowercased User-Agent is of a browser on iOS,
// where each is WebKit, whatever its name.
func onIOS(lua string) bool {
	for _, s := range []string{"fxios/", "crios/", "edgios/", "iphone", "ipad", "ipod"} {
		if strings.Contains(lua, s) {
			return true
		}
	}
	return false
}

// lacksExtension reports whether a raw JA4 lists its hello's extensions and
// ext is not among them.
func lacksExtension(ja4r, ext string) bool {
	parts := strings.Split(ja4r, "_")
	return len(parts) >= 3 && !slices.Contains(strings.Split(parts[2], ","), ext)
}

// WebSocket reports whether a request opens a WebSocket as a browser does,
// with the whole handshake (RFC 6455, 4.1). It is excused from checks that a
// page load has to pass, so the edge lets no page out as its answer.
func WebSocket(r *engine.Request) bool {
	key, err := base64.StdEncoding.DecodeString(r.Header("sec-websocket-key"))
	return r.Method == "GET" && r.Proto == "HTTP/1.1" &&
		strings.EqualFold(r.Header("upgrade"), "websocket") && hasToken(r.Header("connection"), "upgrade") &&
		r.Header("sec-websocket-version") == "13" && err == nil && len(key) == 16 && r.Header("origin") != ""
}

// h2Orders are the orders in which each browser engine sends the
// pseudo-headers of an HTTP/2 request. Published fingerprints disagree on
// Chromium's and Safari's, and an engine can change its order in a
// release, so every order seen for an engine counts as its own. What none
// of them sends (Go, curl and nghttp2, a Firefox User-Agent over
// Chromium's stack) is what this catches.
var h2Orders = map[string][]string{
	"chromium": {"m,a,s,p", "m,s,a,p"},
	"firefox":  {"m,p,a,s"},
	"webkit":   {"m,s,p,a", "m,s,a,p"},
}

// h2Mismatch reports whether a browser User-Agent's engine sends its
// pseudo-headers in another order than the connection did. Every browser
// on iOS and iPadOS is WebKit, whatever its name.
func h2Mismatch(order, fam, lua string) bool {
	if order == "" {
		return false
	}
	eng := ""
	switch {
	case strings.Contains(lua, "iphone") || strings.Contains(lua, "ipad") || strings.Contains(lua, "ipod") ||
		strings.Contains(lua, "crios/") || strings.Contains(lua, "fxios/") || strings.Contains(lua, "edgios/"):
		eng = "webkit"
	case fam == "chrome" || fam == "edge" || fam == "opera":
		eng = "chromium"
	case fam == "firefox":
		eng = "firefox"
	case fam == "safari":
		eng = "webkit"
	default:
		return false
	}
	return !slices.Contains(h2Orders[eng], order)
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
