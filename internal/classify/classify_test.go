package classify

import (
	"maps"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

func TestApply(t *testing.T) {
	cases := []struct {
		ua, category, family string
	}{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36", Browser, "chrome"},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0", Browser, "firefox"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15", Browser, "safari"},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", AICrawler, "gptbot"},
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", SearchEngine, "googlebot"},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0; +https://openai.com/bot)", AIAssistant, "chatgpt-user"},
		{"python-requests/2.32.3", Tool, "python-requests"},
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/141.0.0.0 Safari/537.36", Tool, "headlesschrome"},
		{"sqlmap/1.8.2#stable (https://sqlmap.org)", Scanner, "sqlmap"},
		{"", Unknown, "none"},
		{"SomethingElse/1.0", Unknown, "other"},
	}
	for _, c := range cases {
		r := &engine.Request{Headers: map[string]string{"user-agent": c.ua}}
		Apply(r, nil)
		if r.Client.Category != c.category || r.Client.UAFamily != c.family {
			t.Errorf("%q: got %s/%s, want %s/%s", c.ua, r.Client.Category, r.Client.UAFamily, c.category, c.family)
		}
	}
}

func TestMismatch(t *testing.T) {
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
	cases := []struct {
		name string
		tls  engine.TLSInfo
		want bool
	}{
		{"real chrome", engine.TLSInfo{Source: "edge", Present: true, JA4: "t13d1516h2_x_y", ALPN: "h2", GREASE: true}, false},
		{"no grease", engine.TLSInfo{Source: "edge", Present: true, JA4: "t13d1516h2_x_y", ALPN: "h2"}, true},
		{"no h2", engine.TLSInfo{Source: "edge", Present: true, JA4: "t13d1516h1_x_y", ALPN: "http/1.1", GREASE: true}, true},
		{"hello not parsed", engine.TLSInfo{Source: "edge", Present: true}, true},
		{"from proxy header", engine.TLSInfo{Source: "header", Present: true, JA4: "t13d1516h2_x_y", ALPN: "h2"}, false},
		{"plain http", engine.TLSInfo{}, false},
	}
	for _, c := range cases {
		r := &engine.Request{Headers: map[string]string{"user-agent": chrome}, TLS: c.tls}
		Apply(r, nil)
		if r.Client.UATLSMismatch != c.want {
			t.Errorf("%s: mismatch = %v, want %v", c.name, r.Client.UATLSMismatch, c.want)
		}
	}
}

type fakeVerifier map[string]bool

func (f fakeVerifier) Bot(bot string, r *engine.Request) (string, bool, bool) {
	if f[bot+"|"+r.ClientIP] {
		return "dns", true, false
	}
	return "", true, true
}

// Signature accepts any request whose Signature-Agent is the ChatGPT one.
func (f fakeVerifier) Signature(r *engine.Request) (Agent, bool) {
	if r.Headers["signature-agent"] == `"https://chatgpt.com"` {
		return Agent{Origin: "https://chatgpt.com", Name: "ChatGPT agent", Operator: "openai", Purpose: "agent"}, true
	}
	return Agent{}, false
}

func TestAIClients(t *testing.T) {
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
	v := fakeVerifier{"ChatGPT-User|20.0.0.1": true}

	r := &engine.Request{ClientIP: "20.0.0.1", Headers: map[string]string{
		"user-agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0; +https://openai.com/bot)"}}
	Apply(r, v)
	c := r.Client
	if c.Category != AIAssistant || c.Operator != "openai" || c.AIPurpose != "user" || !c.BotVerified || c.VerifiedBy != "dns" || !c.Verifiable {
		t.Errorf("verified ChatGPT-User: %+v", c)
	}

	r = &engine.Request{ClientIP: "198.51.100.9", Headers: map[string]string{"user-agent": "Mozilla/5.0 (compatible; GPTBot/1.2)"}}
	Apply(r, v)
	if c := r.Client; c.BotVerified || !c.Verifiable || c.Operator != "openai" || c.AIPurpose != "training" {
		t.Errorf("GPTBot from elsewhere: %+v", c)
	}

	// ChatGPT agent: a Chrome User-Agent, identified by its signature.
	r = &engine.Request{ClientIP: "198.51.100.9", Headers: map[string]string{"user-agent": chrome, "signature-agent": `"https://chatgpt.com"`},
		TLS: engine.TLSInfo{Source: "edge", Present: true, JA4: "t13d1516h2_x_y", ALPN: "h2"}}
	Apply(r, v)
	if c := r.Client; c.Category != AIAgent || c.SignatureAgent != "https://chatgpt.com" || c.VerifiedBy != "signature" ||
		c.Bot != "ChatGPT agent" || c.UAFamily != "chrome" || c.ClaimsBrowser || c.UATLSMismatch {
		t.Errorf("signed agent: %+v", c)
	}
}

// Naming a crawler must not switch off the browser checks unless the claim
// is verified, and must not outrank a tool token.
func TestCrawlerClaims(t *testing.T) {
	goTLS := engine.TLSInfo{Source: "edge", Present: true, JA4: "t13i1310h2_x_y", ALPN: "h2"}
	spoof := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Googlebot/2.1"
	v := fakeVerifier{"Googlebot|66.249.66.1": true}

	r := &engine.Request{ClientIP: "203.0.113.5", Headers: map[string]string{"user-agent": spoof}, TLS: goTLS}
	Apply(r, v)
	if r.Client.BotVerified || !r.Client.BotRefuted || !r.Client.ClaimsBrowser || !r.Client.UATLSMismatch {
		t.Errorf("unverified Googlebot claim: %+v", r.Client)
	}

	r = &engine.Request{ClientIP: "66.249.66.1", Headers: map[string]string{"user-agent": spoof}, TLS: goTLS}
	Apply(r, v)
	if !r.Client.BotVerified || r.Client.BotRefuted || r.Client.ClaimsBrowser || r.Client.UATLSMismatch || r.Client.Category != SearchEngine {
		t.Errorf("verified Googlebot: %+v", r.Client)
	}

	r = &engine.Request{Headers: map[string]string{"user-agent": "python-requests/2.32.3 (compatible; Googlebot/2.1)"}}
	Apply(r, v)
	if r.Client.Category != Tool {
		t.Errorf("tool token should win over crawler name: %s", r.Client.Category)
	}
}

func TestBrowserGaps(t *testing.T) {
	const (
		chrome    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
		oldChrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.88 Safari/537.36"
		iosChrome = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/141.0.0.0 Mobile/15E148 Safari/604.1"
		firefox   = "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0"
		safari    = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
		oldSafari = "Mozilla/5.0 (iPhone; CPU iPhone OS 15_8 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Mobile/15E148 Safari/604.1"
	)
	full := map[string]string{"sec-fetch-site": "none", "sec-fetch-mode": "navigate", "accept-encoding": "gzip, deflate, br, zstd", "sec-ch-ua": `"Chromium";v="141"`}
	without := func(names ...string) map[string]string {
		h := map[string]string{}
		for k, v := range full {
			h[k] = v
		}
		for _, n := range names {
			delete(h, n)
		}
		return h
	}
	cases := []struct {
		name, ua, scheme string
		headers          map[string]string
		want             string
	}{
		{"chrome with everything", chrome, "https", full, ""},
		{"chrome, a script", chrome, "https", map[string]string{"accept-encoding": "gzip, deflate"}, "sec-fetch br client-hints"},
		{"chrome without client hints", chrome, "https", without("sec-ch-ua"), "client-hints"},
		{"br with a q value", chrome, "https", map[string]string{"sec-fetch-site": "none", "sec-fetch-mode": "navigate",
			"accept-encoding": "gzip;q=1.0, BR;q=0.9"}, "client-hints"},
		{"plain http", chrome, "http", map[string]string{}, ""},
		{"chrome 79", oldChrome, "https", map[string]string{}, ""},
		{"chrome on ios sends no client hints", iosChrome, "https", without("sec-ch-ua"), ""},
		{"firefox needs no client hints", firefox, "https", without("sec-ch-ua"), ""},
		{"firefox without sec-fetch", firefox, "https", without("sec-fetch-mode"), "sec-fetch"},
		{"safari 18 without br", safari, "https", map[string]string{"sec-fetch-site": "none", "sec-fetch-mode": "navigate", "accept-encoding": "gzip"}, "br"},
		{"safari 15", oldSafari, "https", map[string]string{}, ""},
		{"curl", "curl/8.10.1", "https", map[string]string{}, ""},
	}
	for _, c := range cases {
		h := map[string]string{"user-agent": c.ua}
		for k, v := range c.headers {
			h[k] = v
		}
		r := &engine.Request{Scheme: c.scheme, Headers: h}
		Apply(r, nil)
		if got := strings.Join(r.Client.BrowserGaps, " "); got != c.want {
			t.Errorf("%s: gaps %q, want %q", c.name, got, c.want)
		}
	}
}

func TestUAOSMismatch(t *testing.T) {
	const (
		win     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
		iphone  = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
		android = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36"
		cros    = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
	)
	for _, c := range []struct {
		ua, tcpOS string
		want      bool
	}{
		{win, "windows", false}, {win, "linux", true}, {win, "", false},
		{iphone, "darwin", false}, {iphone, "linux", true},
		{android, "linux", false}, {cros, "linux", false}, {android, "windows", true},
		{"curl/8.10.1", "linux", false}, // not a browser
	} {
		r := &engine.Request{Headers: map[string]string{"user-agent": c.ua}, TCP: engine.TCPInfo{Present: c.tcpOS != "", OS: c.tcpOS}}
		Apply(r, nil)
		if r.Client.UAOSMismatch != c.want {
			t.Errorf("%.40s over %q: mismatch %v", c.ua, c.tcpOS, r.Client.UAOSMismatch)
		}
	}
	r := &engine.Request{Headers: map[string]string{"user-agent": win}, TCP: engine.TCPInfo{Present: true, RTTms: 12.5}, TLS: engine.TLSInfo{RTTms: 190}}
	if Apply(r, nil); r.Client.RTTGapms != 177.5 {
		t.Errorf("rtt gap %v", r.Client.RTTGapms)
	}
}

func TestUAH2Mismatch(t *testing.T) {
	const (
		chrome  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
		firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0"
		safari  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
		crios   = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/141.0.0.0 Mobile/15E148 Safari/604.1"
	)
	for _, c := range []struct {
		ua, order string
		want      bool
	}{
		{chrome, "m,a,s,p", false}, {chrome, "m,s,a,p", false}, {chrome, "m,p,a,s", true}, {chrome, "a,m,p,s", true},
		{firefox, "m,p,a,s", false}, {firefox, "m,a,s,p", true},
		{safari, "m,s,p,a", false}, {safari, "m,s,a,p", false}, {safari, "m,p,s,a", true},
		{crios, "m,s,p,a", false}, {crios, "m,a,s,p", true}, // Chrome on iOS is WebKit
		{chrome, "", false},               // no HTTP/2 seen
		{"curl/8.10.1", "m,p,s,a", false}, // not a browser
	} {
		r := &engine.Request{Headers: map[string]string{"user-agent": c.ua},
			HTTP2: engine.HTTP2Info{Present: c.order != "", PseudoOrder: c.order}}
		Apply(r, nil)
		if r.Client.UAH2Mismatch != c.want {
			t.Errorf("%.40s with %q: mismatch %v", c.ua, c.order, r.Client.UAH2Mismatch)
		}
	}
}

// Browsers as they come over HTTP/3 and with a WebSocket, read by tempeh:
// neither hello is the one of their page loads. Over QUIC none offers
// HTTP/2 and Chrome sends no GREASE; for a WebSocket they offer HTTP/1.1
// only, and Chrome leaves out Sec-Fetch and its client hints.
func TestBrowserTransports(t *testing.T) {
	const (
		chrome  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
		firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0"
		safari  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
		crios   = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/141.0.0.0 Mobile/15E148 Safari/604.1"

		chromeH3  = "q13d0313h3_1301,1302,1303_000a,000d,001b,0029,002b,002d,0033,0039,44cd,ca34,fe0d_0403,0804,0401,0503,0805,0501,0806,0601,0201"
		firefoxH3 = "q13d0315h3_1301,1302,1303_0005,000a,000d,0017,001b,001c,0022,002b,002d,0033,0039,fe0d,ff01_0403,0503,0603,0203,0804,0805,0806,0401,0501,0601,0201"
		chromeWS  = "t13d1517h1_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,0023,0029,002b,002d,0033,ca34,fe0d,ff01_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601"
		firefoxWS = "t13d1516h1_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001c,0022,0029,002b,002d,0033,fe0d,ff01_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201"
		// Go's crypto/tls: quic-go's hello, and one over TCP.
		goH3 = "q13d0309h3_1301,1302,1303_0005,000a,000d,0012,002b,0033,0039,ff01_0804,0403,0807,0805,0806,0401,0501,0601,0503,0603"
		goWS = "t13d1311h1_1301,1302,1303,c009,c00a,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,002b,0033,ff01_0804,0403,0807,0805,0806,0401,0501,0601,0503,0603"
	)
	socket := map[string]string{"upgrade": "websocket", "connection": "Upgrade", "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
		"sec-websocket-version": "13", "origin": "https://shop.example.com", "accept-encoding": "gzip, deflate, br, zstd"}
	without := func(k, v string) map[string]string {
		m := maps.Clone(socket)
		m[k] = v
		return m
	}
	for _, c := range []struct {
		name, ua, raw, alpn string
		grease              bool
		hdr                 map[string]string
		mismatch            bool
		gaps                int
	}{
		{"chrome over HTTP/3", chrome, chromeH3, "h3", false, nil, false, 3},
		{"firefox over HTTP/3", firefox, firefoxH3, "h3", false, nil, false, 2},
		{"safari over HTTP/3: its hello is not known", safari, goH3, "h3", false, nil, false, 2},
		{"chrome on ios over HTTP/3 is WebKit", crios, goH3, "h3", false, nil, false, 2},
		{"go as chrome over HTTP/3", chrome, goH3, "h3", false, nil, true, 3},
		{"go as firefox over HTTP/3", firefox, goH3, "h3", false, nil, true, 2},
		{"another protocol over QUIC", chrome, strings.Replace(chromeH3, "h3_", "dq_", 1), "doq", false, nil, true, 3},
		{"HTTP/3 offered over TCP", chrome, strings.Replace(chromeWS, "h1_", "h3_", 1), "h3", true, nil, true, 3},
		{"chrome's websocket", chrome, chromeWS, "http/1.1", true, socket, false, 0},
		{"firefox's websocket", firefox, firefoxWS, "http/1.1", false, socket, false, 0},
		{"chrome's page load without HTTP/2", chrome, chromeWS, "http/1.1", true, nil, true, 3},
		{"go as chrome with a websocket", chrome, goWS, "http/1.1", false, socket, true, 0},
		{"go as firefox with a websocket", firefox, goWS, "http/1.1", false, socket, true, 0},
		{"an upgrade to something else", chrome, chromeWS, "http/1.1", true, map[string]string{"upgrade": "h2c", "connection": "Upgrade"}, true, 3},
		{"a websocket without its key", chrome, chromeWS, "http/1.1", true, without("sec-websocket-key", ""), true, 2},
		{"a websocket with some key", chrome, chromeWS, "http/1.1", true, without("sec-websocket-key", "x"), true, 2},
		{"a websocket without connection", chrome, chromeWS, "http/1.1", true, without("connection", "keep-alive"), true, 2},
		{"a websocket of no version", chrome, chromeWS, "http/1.1", true, without("sec-websocket-version", ""), true, 2},
		{"a websocket from nowhere", chrome, chromeWS, "http/1.1", true, without("origin", ""), true, 2},
		{"a websocket without br", chrome, chromeWS, "http/1.1", true, without("accept-encoding", "gzip"), false, 1},
	} {
		r := &engine.Request{Method: "GET", Scheme: "https", Proto: "HTTP/1.1", Headers: map[string]string{"user-agent": c.ua},
			TLS: engine.TLSInfo{Source: "edge", Present: true, JA4: c.raw[:10] + "_aaaaaaaaaaaa_bbbbbbbbbbbb", JA4R: c.raw, ALPN: c.alpn, GREASE: c.grease}}
		for k, v := range c.hdr {
			r.Headers[k] = v
		}
		Apply(r, nil)
		if r.Client.UATLSMismatch != c.mismatch || len(r.Client.BrowserGaps) != c.gaps {
			t.Errorf("%s: mismatch %v (want %v), gaps %v (want %d)", c.name, r.Client.UATLSMismatch, c.mismatch, r.Client.BrowserGaps, c.gaps)
		}
	}
	// A CDN's JA4 of a visitor over HTTP/3, or with a WebSocket.
	for ja4, c := range map[string]struct {
		alpn string
		hdr  map[string]string
		want bool
	}{
		"q13d0313h3_55b375c5d22e_b0954bf1abdf": {"h3", nil, false},
		"t13d1517h1_8daaf6152771_c4a234726a38": {"http/1.1", socket, false},
		"t13d1517h1_8daaf6152771_000000000000": {"http/1.1", nil, true},
	} {
		r := &engine.Request{Method: "GET", Scheme: "https", Proto: "HTTP/1.1", Headers: map[string]string{"user-agent": chrome},
			TLS: engine.TLSInfo{Source: "header", Present: true, JA4: ja4, ALPN: c.alpn}}
		for k, v := range c.hdr {
			r.Headers[k] = v
		}
		Apply(r, nil)
		if r.Client.UATLSMismatch != c.want {
			t.Errorf("a proxy's %s: mismatch %v, want %v", ja4, r.Client.UATLSMismatch, c.want)
		}
	}
}

// A Firefox User-Agent goes with NSS's hello, which offers record_size_limit
// (0x001c): over Go's crypto/tls or OpenSSL, it is another stack. Firefox
// on iOS is WebKit; without the raw hello nothing is said.
func TestFirefoxMismatch(t *testing.T) {
	const (
		firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0"
		fxios   = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/144.0 Mobile/15E148 Safari/605.1.15"
		// Firefox 144's hello and Go 1.27's crypto/tls's, raw (fingerprint.JA4R).
		nss   = "t13d1717h2_002f,0035,009c,009d,1301,1302,1303,c009,c00a,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0017,001c,0022,0023,002b,002d,0033,fe0d,ff01_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201"
		gotls = "t13d1312h2_002f,0035,009c,009d,1301,1302,1303,c009,c00a,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,002b,002d,0033,ff01_0804,0403,0805,0503,0806,0603,0401,0501,0601,0201"
	)
	for _, c := range []struct {
		name, ua, raw string
		want          bool
	}{
		{"firefox over nss", firefox, nss, false},
		{"firefox over go", firefox, gotls, true},
		{"firefox on ios", fxios, gotls, false}, // WebKit's hello: GREASE, and no 0x001c
		{"no raw hello", firefox, "", false},
	} {
		r := &engine.Request{Headers: map[string]string{"user-agent": c.ua},
			TLS: engine.TLSInfo{Source: "edge", Present: true, JA4: "t13d1717h2_x_y", JA4R: c.raw, ALPN: "h2"}}
		r.TLS.GREASE = c.ua == fxios
		Apply(r, nil)
		if r.Client.UATLSMismatch != c.want {
			t.Errorf("%s: mismatch = %v, want %v", c.name, r.Client.UATLSMismatch, c.want)
		}
	}
}
