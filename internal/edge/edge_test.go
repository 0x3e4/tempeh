package edge

import (
	"compress/gzip"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/certs"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/geo"
	"github.com/0x3e4/tempeh/internal/geo/geotest"
	"github.com/0x3e4/tempeh/internal/state"
)

const browserUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"

type harness struct {
	t         *testing.T
	srv       *Server
	front     *httptest.Server
	upstream  *httptest.Server
	lastHdr   http.Header
	lastBody  []byte
	mu        sync.Mutex    // lastBody, for upstream requests still running after the response
	hits      atomic.Int64  // requests that reached the upstream
	hold      chan struct{} // /slow requests wait until this is closed
	fetched   sync.Map      // Host -> true, for tempeh's own robots.txt and document fetches
	ownClient atomic.Value  // netip.Addr: Forwarded on /own-listener
	ownCopy   atomic.Value  // netip.Addr: Forwarded on a copy of it, as the MCP tools make one
	lastTrail http.Header   // the trailers of the last request upstream
	cfg       *config.Config
}

// newHarness runs the repository's default policies and local Sigma rules
// in front of a fake upstream.
func newHarness(t *testing.T, extraYAML string) *harness {
	t.Helper()
	h := &harness{t: t, hold: make(chan struct{})}
	h.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/own-listener" { // tempeh's own listener behind a route: whom it takes for the client
			client, _ := h.srv.Forwarded(r)
			h.ownClient.Store(client)
			copied, _ := h.srv.Forwarded(inProcessCopy(r, h.srv.ClientHeaders()))
			h.ownCopy.Store(copied)
		}
		if r.UserAgent() == "tempeh robots.txt check" || r.UserAgent() == "tempeh openapi" {
			h.fetched.Store(r.Host, true)
		}
		if r.URL.Path == "/robots.txt" && r.UserAgent() == "tempeh robots.txt check" {
			io.WriteString(w, "User-agent: CCBot\nDisallow: /private\n")
			return // tempeh's own fetch: not a request that went through
		}
		if r.UserAgent() == "tempeh site-style" { // tempeh reading the site's look
			h.fetched.Store(r.Host, true)
			switch r.URL.Path {
			case "/":
				w.Header().Set("Content-Type", "text/html")
				io.WriteString(w, `<html><head><meta property="og:site_name" content="The Upstream Shop"><link rel="stylesheet" href="/my%20site.css"></head><body>`)
			case "/my site.css": // escaped once in the link, decoded once here
				w.Header().Set("Content-Type", "text/css")
				io.WriteString(w, `:root{--primary:#0b5394} body{background:#fdfcf7;color:#1c1c1c}`)
			default:
				http.NotFound(w, r)
			}
			return
		}
		if r.UserAgent() == "tempeh openapi" { // tempeh fetching the API's document
			if r.URL.Path != "/api/openapi.json" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, apiDocument)
			return
		}
		h.hits.Add(1)
		if strings.HasPrefix(r.URL.Path, "/heavy") {
			time.Sleep(30 * time.Millisecond) // a page that makes the upstream work
		}
		if strings.HasPrefix(r.URL.Path, "/slow") {
			<-h.hold
			return // concurrent: don't touch lastHdr/lastBody
		}
		if r.URL.Path == "/v1/models" || r.URL.Path == "/api/tags" { // an AI service this site does not run
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		h.setBody(b)
		h.lastHdr = r.Header.Clone()
		h.lastTrail = r.Trailer.Clone()
		if strings.HasPrefix(r.URL.Path, "/mcp") && r.Header.Get("Mcp-Session-Id") == "" {
			w.Header().Set("Mcp-Session-Id", "srv-session-1") // an MCP server starting a session
		}
		if r.URL.Path == "/sitemap.xml" { // the site's pages, for the search's crawl
			w.Header().Set("Content-Type", "application/xml")
			io.WriteString(w, `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>/article</loc></url></urlset>`)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/article") { // a page with content (markdown); ?native=1 answers Markdown itself, ?gz=1 gzips
			if r.URL.Query().Get("native") != "" && strings.Contains(r.Header.Get("Accept"), "text/markdown") {
				w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
				io.WriteString(w, "# Native\n")
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("ETag", `"a1"`)
			page := `<html><head><title>Article</title></head><body><nav>menu</nav><main><h1>Hello</h1><p>Read <a href="/more">more</a>.</p></main></body></html>`
			if r.URL.Query().Get("gz") != "" {
				w.Header().Set("Content-Encoding", "gzip")
				zw := gzip.NewWriter(w)
				io.WriteString(zw, page)
				zw.Close()
				return
			}
			io.WriteString(w, page)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/html") { // an HTML page; ?own= sends its own Onion-Location
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if own := r.URL.Query().Get("own"); own != "" {
				w.Header().Set("Onion-Location", own)
			}
			if own := r.URL.Query().Get("nel"); own != "" { // its own NEL policy
				w.Header().Set("NEL", own)
			}
			if cc := r.URL.Query().Get("cache"); cc != "" {
				w.Header().Set("Cache-Control", cc)
			}
			if own := r.URL.Query().Get("csp"); own != "" { // its own reporting policy
				w.Header().Set("Content-Security-Policy-Report-Only", own)
			}
			io.WriteString(w, "<!doctype html><title>page</title>")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/powered") { // an upstream that names its software
			w.Header().Set("Server", "nginx/1.29.8")
			w.Header().Set("X-Powered-By", "PHP/8.4.1")
			w.Header().Set("X-Custom", "kept")
		}
		if strings.HasPrefix(r.URL.Path, "/cookie") {
			w.Header().Add("Set-Cookie", r.URL.Query().Get("set"))
			w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		}
		if strings.HasPrefix(r.URL.Path, "/big") {
			io.WriteString(w, strings.Repeat("x", 32<<20))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/drip") { // a stream that waits between its writes
			for i := range 2 {
				if i > 0 {
					time.Sleep(1500 * time.Millisecond)
				}
				io.WriteString(w, "data: tick\n\n")
				w.(http.Flusher).Flush()
			}
			return
		}
		if strings.HasPrefix(r.URL.Path, "/missing") {
			http.NotFound(w, r)
			return
		}
		// An identity provider's login: 200 with the form and its error for
		// a wrong password (past 64 KiB of page), a redirect for the right
		// one; /idp/back sends a wrong one back to the form with ?error.
		if strings.HasPrefix(r.URL.Path, "/idp/") {
			form, _ := url.ParseQuery(string(b))
			switch {
			case form.Get("password") == "right":
				w.Header().Set("Location", "/home")
				w.WriteHeader(http.StatusFound)
			case r.URL.Path == "/idp/back":
				w.Header().Set("Location", "/login?error=invalid")
				w.WriteHeader(http.StatusFound)
			default:
				io.WriteString(w, `<form><span id="input-error">Invalid username or password.</span>`+strings.Repeat(" ", 70<<10)+"</form>")
			}
			return
		}
		if code, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/status/")); err == nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "120")
			w.Header().Set("Set-Cookie", "seen=1")
			w.Header().Set("Content-Security-Policy", "default-src 'none'")
			w.WriteHeader(code)
			io.WriteString(w, `{"error":"from the app"}`)
			return
		}
		io.WriteString(w, "hello")
	}))
	t.Cleanup(h.upstream.Close)

	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "tempeh.yaml")
	yaml := `
upstream: ` + h.upstream.URL + `
sigma: {paths: [../../rules/sigma/local]}
events: {path: ""}
` + extraYAML
	if !strings.Contains(extraYAML, "policies:") {
		yaml += "policies: [../../policies]\n"
	}
	if !strings.Contains(extraYAML, "tarpit:") {
		yaml += "tarpit: {delay: 10ms}\n"
	}
	if err := os.WriteFile(cfgFile, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	h.cfg = cfg
	rs, diag := cfg.BuildRules(nil, nil)
	if !diag.OK() {
		t.Fatalf("rules failed to load: %v %+v", diag.PolicyErrors, diag.Sigma.Failed)
	}
	bans, _ := state.NewBans("")
	evlog, _ := events.Open(cfg.Events)
	tr := state.NewTracker(1000, time.Hour)
	h.srv, err = New(cfg, engine.New(rs), tr, bans, evlog, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h.front = httptest.NewServer(h.srv)
	t.Cleanup(h.front.Close)
	return h
}

func (h *harness) setBody(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastBody = b
}

func (h *harness) body() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastBody
}

func (h *harness) get(path string, hdr map[string]string) (*http.Response, events.Event) {
	h.t.Helper()
	req, _ := http.NewRequest("GET", h.front.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return h.do(h.front.Client(), req)
}

func (h *harness) do(c *http.Client, req *http.Request) (*http.Response, events.Event) {
	h.t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	evs := h.srv.Events.Recent(1, nil)
	if len(evs) == 0 {
		h.t.Fatal("no event recorded")
	}
	if errs := evs[0].Decision.Errors; len(errs) > 0 {
		h.t.Errorf("rule errors: %v", errs)
	}
	return resp, evs[0]
}

var browserHeaders = map[string]string{"User-Agent": browserUA, "Accept-Language": "en-US,en;q=0.9", "Accept": "text/html"}

func TestAllowAndForwardHeaders(t *testing.T) {
	h := newHarness(t, "")
	resp, ev := h.get("/", browserHeaders)
	if resp.StatusCode != 200 || ev.Decision.Action != engine.ActionAllow {
		t.Fatalf("status %d, decision %+v", resp.StatusCode, ev.Decision)
	}
	if h.lastHdr.Get("X-Tempeh-Request-Id") != ev.Request.ID || h.lastHdr.Get("X-Real-Ip") != "127.0.0.1" {
		t.Errorf("upstream headers: %v", h.lastHdr)
	}
	if ev.Request.Client.Category != "browser" {
		t.Errorf("category = %s", ev.Request.Client.Category)
	}
}

func TestClientCannotSpoofTempehHeaders(t *testing.T) {
	h := newHarness(t, "")
	hdr := map[string]string{"X-Tempeh-JA4": "fake"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	h.get("/", hdr)
	if h.lastHdr.Get("X-Tempeh-Ja4") != "" {
		t.Errorf("spoofed header reached upstream: %v", h.lastHdr)
	}
}

func TestBlocks(t *testing.T) {
	h := newHarness(t, "")
	cases := []struct {
		path, ua, rule string
	}{
		{"/", "sqlmap/1.8.2#stable (https://sqlmap.org)", "known-scanner"},
		{"/.git/config", browserUA, "sensitive-files"},
		{"/%2e%65nv", browserUA, "sensitive-files"},                                                      // encoded /.env
		{"/fetch?url=http://169.254.169.254/latest/", browserUA, "6f1e2a0c-7d43-4c55-9a1b-0d7b6c3e9a01"}, // Sigma, score 60 ...
	}
	for _, c := range cases {
		hdr := map[string]string{"User-Agent": c.ua, "Accept-Language": "en"}
		_, ev := h.get(c.path, hdr)
		found := false
		for _, m := range ev.Decision.Matches {
			found = found || m.Rule == c.rule
		}
		if !found {
			t.Errorf("%s (%s): rule %s did not match; matches %+v", c.path, c.ua, c.rule, ev.Decision.Matches)
		}
	}
	// The scanner and the file probes are blocked outright.
	resp, ev := h.get("/.env", browserHeaders)
	if resp.StatusCode != 403 || ev.Decision.Action != engine.ActionBlock {
		t.Errorf(".env: status %d, %+v", resp.StatusCode, ev.Decision)
	}
}

// A Brotli body never reaches the upstream, whatever its type; gzip and
// encodings that only look like br pass.
func TestBrotliRequestBody(t *testing.T) {
	h := newHarness(t, "")
	for _, c := range []struct {
		ctype, enc string
		blocked    bool
	}{
		{"application/octet-stream", "br", true},
		{"", "BR", true},
		{"text/plain", "gzip, br", true},
		{"application/octet-stream", "br ,identity", true},
		{"application/json", "br", true}, // refused by limits.body.encoding too
		{"application/octet-stream", "gzip", false},
		{"application/octet-stream", "x-br", false},
		{"application/octet-stream", "brotli2", false},
	} {
		req, _ := http.NewRequest("POST", h.front.URL+"/upload", strings.NewReader("\x1b\x00\x00\x00"))
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		if c.ctype != "" {
			req.Header.Set("Content-Type", c.ctype)
		}
		req.Header.Set("Content-Encoding", c.enc)
		resp, ev := h.do(h.front.Client(), req)
		matched := false
		for _, m := range ev.Decision.Matches {
			matched = matched || m.Rule == "brotli-request-body"
		}
		if matched != c.blocked || c.blocked && resp.StatusCode != http.StatusForbidden {
			t.Errorf("%q %q: status %d, matched %v, want blocked %v", c.ctype, c.enc, resp.StatusCode, matched, c.blocked)
		}
	}
}

// PHP2Shell's session id: as an upload part, and in a form PHP never
// issues, in a cookie or the query. Real session ids pass.
func TestPHPSessionRules(t *testing.T) {
	h := newHarness(t, "")
	part := func(name string) string { return `Content-Disposition: form-data; name="` + name + `"` + "\r\n\r\nx" }
	for _, c := range []struct {
		name    string
		blocked bool
	}{
		{"PHPSESSID", true},
		{"phpsessid", true},
		{"  PHPSESSID", true},
		{"PHPSESSID[]", true},
		{"PHPSESSID_old", false},
		{"my_PHPSESSID", false},
	} {
		resp, ev := h.post("", mpType, multipartBody(part("title"), part(c.name)), false)
		if m := findMatch(ev, "php-session-id-in-upload"); (m != nil) != c.blocked || c.blocked && resp.StatusCode != http.StatusForbidden {
			t.Errorf("upload field %q: status %d, matched %v", c.name, resp.StatusCode, m != nil)
		}
	}
	// A NUL in a part's headers, where PHP ends the name, is refused
	// before any rule: the parsers read such a line apart.
	if resp, ev := h.post("", mpType, multipartBody(part("title"), part("PHPSESSID\x00x")), false); resp.StatusCode != http.StatusForbidden || findMatch(ev, "limits.body.multipart_header") == nil {
		t.Errorf("a NUL in a part's headers: status %d, %+v", resp.StatusCode, ev.Decision.Matches)
	}
	form := "application/x-www-form-urlencoded"
	if _, ev := h.post("", form, []byte("PHPSESSID=abc&a=1"), false); findMatch(ev, "php-session-id-in-upload") != nil {
		t.Error("a urlencoded form (session.use_trans_sid) is not an upload")
	}

	sid := "k3vdo1q8m0lsb2hn9e7c4a6fpt"
	for _, c := range []struct {
		cookie, query string
		blocked       bool
	}{
		{"PHPSESSID=" + sid, "", false},
		{"theme=dark; PHPSESSID=" + sid + "; lang=de", "", false},
		{"PHPSESSID=" + sid + ", lang=de", "", false}, // HTTP/2 cookies, joined
		{"PHPSESSID=a,b-c", "", false},                // sid_bits_per_character 6
		{"PHPSESSID=", "", false},
		{"", "PHPSESSID=" + sid + "&page=2", false},
		{"PHPSESSID=%00", "", true},
		{"PHPSESSID=a<b", "", true},
		{"lang=de; phpsessid=abc'", "", true},
		{"PHPSESSID=" + strings.Repeat("a", 257), "", true},
		{"", "PHPSESSID=%00", true},
		{"", "page=2&PHPSESSID=a%2500", true},
		{"", "PHPSESSID=" + strings.Repeat("b", 300), true},
	} {
		req, _ := http.NewRequest("GET", h.front.URL+"/index.php?"+c.query, nil)
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		if c.cookie != "" {
			req.Header.Set("Cookie", c.cookie)
		}
		resp, ev := h.do(h.front.Client(), req)
		if m := findMatch(ev, "php-session-id-malformed"); (m != nil) != c.blocked || c.blocked && resp.StatusCode != http.StatusForbidden {
			t.Errorf("cookie %q query %q: status %d, matched %v", c.cookie, c.query, resp.StatusCode, m != nil)
		}
	}
}

// Java4Shell's Base64: blocked where a Java app decodes it, real tokens and
// long names with empty values pass.
func TestBase64BadPadding(t *testing.T) {
	h := newHarness(t, "")
	bad := strings.Repeat("A", 64) + "="
	for _, c := range []struct {
		path    string
		hdr     map[string]string
		blocked bool
	}{
		{"/rest/api?token=" + bad, nil, true},
		{"/rest/api", map[string]string{"Authorization": "Basic " + bad}, true},
		{"/rest/api", map[string]string{"Cookie": "JSESSIONID=" + bad}, true},
		{"/rest/api", map[string]string{"Authorization": "Basic dXNlcjpwYXNzd29yZDEyMw=="}, false},
		{"/search?search_query_text=&page_number_selected=&q=" + strings.Repeat("A", 63) + "=", nil, false},
	} {
		hdr := map[string]string{}
		for k, v := range browserHeaders {
			hdr[k] = v
		}
		for k, v := range c.hdr {
			hdr[k] = v
		}
		resp, ev := h.get(c.path, hdr)
		if m := findMatch(ev, "base64-bad-padding"); (m != nil) != c.blocked || c.blocked && resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %v: status %d, matched %v", c.path, c.hdr, resp.StatusCode, m != nil)
		}
	}
}

func TestReputationEscalates(t *testing.T) {
	h := newHarness(t, "")
	// A webshell hit that succeeds is only known after the response ...
	resp, ev := h.get("/uploads/shell.php", browserHeaders)
	if resp.StatusCode != 200 || len(ev.ResponseMatches) != 1 {
		t.Fatalf("webshell request: status %d, response matches %+v", resp.StatusCode, ev.ResponseMatches)
	}
	// ... and makes the client's next, harmless request blocked.
	resp, ev = h.get("/", browserHeaders)
	if resp.StatusCode != 403 || ev.Decision.Matches[0].Rule != "reputation" {
		t.Fatalf("follow-up: status %d, %+v", resp.StatusCode, ev.Decision)
	}
}

func TestBan(t *testing.T) {
	h := newHarness(t, "")
	ban, err := h.srv.Bans.Add("ip", "127.0.0.1", "test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	resp, ev := h.get("/", browserHeaders)
	if resp.StatusCode != 403 || ev.Ban != ban.ID {
		t.Fatalf("status %d, ban %q", resp.StatusCode, ev.Ban)
	}
}

func TestForwardedForTrust(t *testing.T) {
	hdr := map[string]string{"X-Forwarded-For": "198.51.100.7, 10.1.1.1"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	untrusted := newHarness(t, "")
	_, ev := untrusted.get("/", hdr)
	if ev.Request.ClientIP != "127.0.0.1" {
		t.Errorf("untrusted peer could set client ip: %s", ev.Request.ClientIP)
	}
	if got := untrusted.lastHdr.Get("X-Forwarded-For"); got != "127.0.0.1" {
		t.Errorf("untrusted X-Forwarded-For forwarded: %q", got)
	}

	trusted := newHarness(t, "trusted_proxies: [127.0.0.1, 10.0.0.0/8]\n")
	_, ev = trusted.get("/", hdr)
	if ev.Request.ClientIP != "198.51.100.7" {
		t.Errorf("client ip = %s, want 198.51.100.7", ev.Request.ClientIP)
	}
}

// TestTLSFingerprint terminates TLS with the capturing listener. Go's TLS
// client sends no GREASE, so a Chrome User-Agent over it is a mismatch.
func TestTLSFingerprint(t *testing.T) {
	h := newHarness(t, "")
	ts := httptest.NewUnstartedServer(h.srv)
	ln, err := listenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The listener and TLS setup of Run: tempeh's tlsConns, HTTP/2 by ALPN.
	cert, err := SelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Certs = certs.Static(cert, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ts.Listener = h.srv.tlsListener(ts.Config, captureListener{Listener: ln})
	ts.Config.ConnContext = connContext
	ts.Start()
	defer ts.Close()
	client := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	req, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/", nil)
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept-Language", "en")
	// The headers Chrome sends, so only the handshake gives it away.
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Ch-Ua", `"Chromium";v="141"`)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	resp, ev := h.do(client, req)
	tl := ev.Request.TLS
	if !tl.Present || tl.Source != "edge" || !strings.HasPrefix(tl.JA4, "t13i") || tl.ALPN != "h2" || tl.GREASE {
		t.Fatalf("tls info: %+v", tl)
	}
	// Go offers and agrees to the hybrid post-quantum key exchange.
	if tl.Group != "X25519MLKEM768" || !tl.PQ || !tl.PQOffered {
		t.Errorf("key exchange: %q pq %v offered %v", tl.Group, tl.PQ, tl.PQOffered)
	}
	if o := Observation(&ev); o.TLSGroup != "X25519MLKEM768" || !o.TLSPQ {
		t.Errorf("observed key exchange: %q %v", o.TLSGroup, o.TLSPQ)
	}
	// A client of classical curves only.
	classic := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}}}
	creq, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/", nil)
	if cresp, cev := h.do(classic, creq); cev.Request.TLS.Group != "x25519" || cev.Request.TLS.PQ || cev.Request.TLS.PQOffered {
		t.Errorf("classical key exchange: %+v", cev.Request.TLS)
	} else {
		cresp.Body.Close()
	}
	if ev.Request.Proto != "HTTP/2.0" || ev.Request.Scheme != "https" {
		t.Errorf("proto %s scheme %s", ev.Request.Proto, ev.Request.Scheme)
	}
	if !ev.Request.Client.UATLSMismatch {
		t.Error("expected ua_tls_mismatch")
	}
	// Go's HTTP/2 client: its own settings and pseudo-header order, which
	// no Chromium sends.
	h2 := ev.Request.HTTP2
	if !h2.Present || h2.PseudoOrder == "" || h2.Settings == "" || !strings.HasSuffix(h2.Fingerprint, "|"+h2.PseudoOrder) ||
		!slices.Contains(h2.HeaderOrder, "user-agent") || !ev.Request.Client.UAH2Mismatch {
		t.Fatalf("h2 info: %+v, ua_h2_mismatch %v", h2, ev.Request.Client.UAH2Mismatch)
	}
	t.Logf("Go client h2: %s %v", h2.Fingerprint, h2.HeaderOrder)
	if resp.StatusCode != 200 {
		t.Errorf("status %d", resp.StatusCode)
	}
	t.Logf("Go client JA4: %s", tl.JA4)

	// On Linux the SYN of this Linux client was kept: its stack, and a
	// Linux User-Agent that agrees.
	if tc := ev.Request.TCP; runtime.GOOS == "linux" {
		if !tc.Present || tc.OS != "linux" || !strings.HasPrefix(tc.Fingerprint, "64_") || tc.Hops != 0 || ev.Request.Client.UAOSMismatch {
			t.Errorf("tcp info: %+v, ua_os_mismatch %v", tc, ev.Request.Client.UAOSMismatch)
		}
		t.Logf("loopback SYN: %s, rtt tcp %v ms tls %v ms", tc.Fingerprint, tc.RTTms, tl.RTTms)
	}
}

func TestTarpitCap(t *testing.T) {
	h := newHarness(t, "tarpit: {delay: 10ms, max_concurrent: 1, then: block}\n")
	// Scripted login: tarpit, then block (then: block).
	req, _ := http.NewRequest("POST", h.front.URL+"/login", strings.NewReader("u=a&p=b"))
	req.Header.Set("User-Agent", "python-requests/2.32.3")
	start := time.Now()
	resp, ev := h.do(h.front.Client(), req)
	if ev.Decision.Action != engine.ActionTarpit || resp.StatusCode != 403 || time.Since(start) < 10*time.Millisecond {
		t.Fatalf("status %d after %v, %+v", resp.StatusCode, time.Since(start), ev.Decision)
	}
}

// Regression: path tricks must not get around path-based policies.
func TestNormalizedPathPolicies(t *testing.T) {
	h := newHarness(t, "tarpit: {delay: 1ms, then: block}\n")
	for _, p := range []string{"/login", "/%6cogin", "//login", "/./login", "/x/../login", "/LOGIN"} {
		req, _ := http.NewRequest("POST", h.front.URL+p, strings.NewReader("u=a"))
		req.Header.Set("User-Agent", "python-requests/2.32.3")
		_, ev := h.do(h.front.Client(), req)
		if ev.Decision.Action != engine.ActionTarpit {
			t.Errorf("%s: %s, want tarpit", p, ev.Decision.Action)
		}
	}
}

// Regression: every X-Forwarded-For line from a trusted proxy is forwarded.
func TestForwardedForMultipleLines(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1, 10.0.0.0/8]\n")
	req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Add("X-Forwarded-For", "198.51.100.7")
	req.Header.Add("X-Forwarded-For", "10.9.9.9")
	_, ev := h.do(h.front.Client(), req)
	if ev.Request.ClientIP != "198.51.100.7" { // 10.9.9.9 is a trusted hop
		t.Fatalf("client ip %s", ev.Request.ClientIP)
	}
	if got := h.lastHdr.Get("X-Forwarded-For"); got != "198.51.100.7, 10.9.9.9, 127.0.0.1" {
		t.Errorf("upstream X-Forwarded-For = %q", got)
	}
}

func TestGeoIPHeader(t *testing.T) {
	trusted := newHarness(t, "trusted_proxies: [127.0.0.1]\ngeoip: {header: CF-IPCountry}\n")
	for in, want := range map[string]string{"de": "DE", "XX": "", "T1": "T1", "<script>": ""} {
		if _, ev := trusted.get("/", map[string]string{"CF-IPCountry": in}); ev.Request.Client.Country != want {
			t.Errorf("trusted %q: country %q, want %q", in, ev.Request.Client.Country, want)
		}
	}
	untrusted := newHarness(t, "geoip: {header: CF-IPCountry}\n")
	if _, ev := untrusted.get("/", map[string]string{"CF-IPCountry": "DE"}); ev.Request.Client.Country != "" {
		t.Errorf("untrusted peer set the country: %q", ev.Request.Client.Country)
	}
}

// With a database as well, the header still wins; the database's country is
// kept beside it only when the two disagree.
func TestGeoIPHeaderAndDatabase(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\ngeoip: {header: CF-IPCountry}\n")
	file := filepath.Join(t.TempDir(), "country.mmdb")
	os.WriteFile(file, geotest.MMDB(), 0o644) // 127.0.0.1 is in its US half
	db, err := geo.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Geo = db
	for _, c := range []struct{ header, country, db string }{
		{"FR", "FR", "US"}, // a VPN routed through France, registered in the US
		{"us", "US", ""},   // they agree
		{"", "US", ""},     // no header: the database alone
		{"XX", "US", ""},   // the proxy does not know: the database alone
	} {
		hdr := map[string]string{}
		if c.header != "" {
			hdr["CF-IPCountry"] = c.header
		}
		if _, ev := h.get("/", hdr); ev.Request.Client.Country != c.country || ev.Request.Client.CountryDB != c.db {
			t.Errorf("header %q: country %q, country_db %q; want %q, %q", c.header, ev.Request.Client.Country, ev.Request.Client.CountryDB, c.country, c.db)
		}
	}
}

// Regression: a JA4 from a trusted proxy header says nothing about GREASE,
// so real browsers behind it must not be flagged.
func TestJA4HeaderNoFalseMismatch(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nja4_header: X-JA4\n")
	hdr := map[string]string{"X-JA4": "t13d1516h2_8daaf6152771_e5627efa2ab1"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	_, ev := h.get("/", hdr)
	if !ev.Request.TLS.Present || ev.Request.TLS.Source != "header" || ev.Request.Client.UATLSMismatch {
		t.Fatalf("tls %+v mismatch %v", ev.Request.TLS, ev.Request.Client.UATLSMismatch)
	}
}

// Regression: behind a CDN that terminates TLS and opens its own TLS
// connection to tempeh (Cloudflare), the handshake, the SYN and the HTTP/2
// settings are the CDN's. They must not be held against the client the
// trusted proxy names, or every browser behind it looks like a script.
func TestProxiedConnectionIsNotTheClient(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		header     bool
	}{
		{"no ja4 header", "trusted_proxies: [127.0.0.1]\n", false},
		{"ja4 header", "trusted_proxies: [127.0.0.1]\nja4_header: X-JA4\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, tc.yaml)
			ts := httptest.NewUnstartedServer(h.srv)
			ln, err := listenTCP("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			cert, err := SelfSigned()
			if err != nil {
				t.Fatal(err)
			}
			h.srv.Certs = certs.Static(cert, slog.New(slog.NewTextHandler(io.Discard, nil)))
			ts.Listener = h.srv.tlsListener(ts.Config, captureListener{Listener: ln})
			ts.Config.ConnContext = connContext
			ts.Start()
			defer ts.Close()
			client := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

			get := func(xff string) events.Event {
				req, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/", nil)
				for k, v := range browserHeaders {
					req.Header.Set(k, v)
				}
				req.Header.Set("Sec-Fetch-Site", "none")
				req.Header.Set("Sec-Fetch-Mode", "navigate")
				req.Header.Set("Sec-Ch-Ua", `"Chromium";v="141"`)
				req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
				req.Header.Set("X-JA4", "t13d1516h2_8daaf6152771_e5627efa2ab1")
				if xff != "" {
					req.Header.Set("X-Forwarded-For", xff)
				}
				_, ev := h.do(client, req)
				return ev
			}

			// Forwarded for another client: nothing of the connection is its.
			ev := get("198.51.100.7")
			r := ev.Request
			if r.ClientIP != "198.51.100.7" || r.Client.UATLSMismatch || r.Client.UAH2Mismatch || r.Client.UAOSMismatch ||
				r.HTTP2.Present || r.TCP.Present || r.TCP.RTTms != 0 || r.TLS.RTTms != 0 {
				t.Fatalf("proxied: client %s tls %+v h2 %+v tcp %+v mismatch tls=%v h2=%v os=%v", r.ClientIP, r.TLS, r.HTTP2, r.TCP,
					r.Client.UATLSMismatch, r.Client.UAH2Mismatch, r.Client.UAOSMismatch)
			}
			if tc.header != (r.TLS.Present && r.TLS.Source == "header" && r.TLS.JA4 == "t13d1516h2_8daaf6152771_e5627efa2ab1") {
				t.Fatalf("proxied tls: %+v", r.TLS)
			}
			if !tc.header && r.TLS.Present {
				t.Fatalf("the proxy's handshake was taken for the client's: %+v", r.TLS)
			}

			// The trusted peer as the client itself: its own handshake.
			if r := get("").Request; r.TLS.Source != "edge" || !r.Client.UATLSMismatch || !r.HTTP2.Present {
				t.Fatalf("direct from the trusted peer: tls %+v h2 %+v", r.TLS, r.HTTP2)
			}
			// Its hello read here is kept raw too, and is the JA4's.
			if r := get("").Request; !strings.HasPrefix(r.TLS.JA4R, strings.SplitN(r.TLS.JA4, "_", 2)[0]+"_") || !strings.Contains(r.TLS.JA4R, "1301") {
				t.Fatalf("raw hello: %q of %q", r.TLS.JA4R, r.TLS.JA4)
			}
			// A proxy's header brings the JA4 only.
			if r := get("198.51.100.7").Request; r.TLS.JA4R != "" {
				t.Fatalf("raw hello from a header: %q", r.TLS.JA4R)
			}
		})
	}
}
