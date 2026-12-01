package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/share"
	"github.com/0x3e4/tempeh/internal/state"
)

// openShare opens a shared link on the edge as the person it was sent to.
func (e *env) openShare(method, link string) (int, http.Header, string) {
	e.t.Helper()
	path := link[strings.Index(link, "/.tempeh/share/"):]
	req, _ := http.NewRequest(method, e.front.URL+path, nil)
	req.Host = "shop.example.com"
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func TestShareLink(t *testing.T) {
	e := setup(t)
	e.a.Edge.Shares, _ = state.NewShares("")

	// The request someone asks about: a script after a secret file.
	req, _ := http.NewRequest("GET", e.front.URL+"/.env?reset_token=s3cr3t", nil)
	req.Host = "shop.example.com"
	req.Header.Set("User-Agent", "curl/8.9.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	ev := e.a.Edge.Events.Recent(1, nil)[0]
	id := ev.Request.ID

	if code := e.call("POST", "/v1/events/"+id+"/share", "reader", nil, nil); code != http.StatusForbidden {
		t.Fatalf("the read token made a link: %d", code)
	}
	for body, why := range map[string]string{
		`{"ttl":"800h"}`:          "longer than share.max_ttl",
		`{"views":101}`:           "too many views",
		`{"detail":"everything"}`: "an unknown detail",
		`{"ttl":"-1h"}`:           "a negative ttl",
	} {
		if code := e.call("POST", "/v1/events/"+id+"/share", "admin", []byte(body), nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", why, code)
		}
	}
	if code := e.call("POST", "/v1/events/nope/share", "admin", nil, nil); code != http.StatusNotFound {
		t.Errorf("an unknown request: %d", code)
	}

	var link ShareLink
	if code := e.call("POST", "/v1/events/"+id+"/share", "admin", nil, &link); code != http.StatusCreated {
		t.Fatalf("create: %d", code)
	}
	token := link.URL[strings.LastIndex(link.URL, "/")+1:]
	if !strings.HasPrefix(link.URL, "https://shop.example.com/.tempeh/share/") || len(token) != 22 || link.Views != 1 || link.Detail != "summary" {
		t.Fatalf("link %+v", link)
	}
	var list []state.ShareInfo
	e.call("GET", "/v1/shares", "reader", nil, &list)
	raw, _ := json.Marshal(list)
	if len(list) != 1 || list[0].ID != link.ID || strings.Contains(string(raw), token) {
		t.Fatalf("list %s", raw)
	}

	// A link preview or mail scanner: GET shows a button and uses nothing up.
	for range 2 {
		code, hdr, body := e.openShare("GET", link.URL)
		if code != 200 || !strings.Contains(body, "Open the report") || strings.Contains(body, "127.0.0.1") {
			t.Fatalf("GET: %d %s", code, body)
		}
		if csp := hdr.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") || strings.Contains(csp, "script-src") {
			t.Errorf("CSP %q", csp)
		}
		if hdr.Get("Cache-Control") != "no-store, no-transform" || hdr.Get("Referrer-Policy") != "no-referrer" || hdr.Get("X-Robots-Tag") == "" {
			t.Errorf("headers %v", hdr)
		}
		// The preview a chat app shows: the open page's words and the
		// site's logo, nothing of the report.
		for _, want := range []string{`<meta property="og:title" content="A report was shared with you">`,
			`<meta property="og:description" content="It explains`, `<meta property="og:image" content="http://shop.example.com/.tempeh/share/logo">`} {
			if !strings.Contains(body, want) {
				t.Fatalf("no %s in the open page", want)
			}
		}
	}
	if code, hdr, body := e.openShare("GET", "https://shop.example.com/.tempeh/share/logo"); code != 200 ||
		hdr.Get("Content-Type") != "image/png" || !strings.HasPrefix(body, "\x89PNG") {
		t.Fatalf("preview image: %d %s", code, hdr.Get("Content-Type"))
	}
	if code, _, _ := e.openShare("POST", "https://shop.example.com/.tempeh/share/logo"); code != 404 {
		t.Fatalf("POST of the preview image: %d", code)
	}

	// The client that was refused may be the one opening it, banned or not.
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"ip","value":"127.0.0.1"}`), nil); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("ban: %d", code)
	}
	code, _, body := e.openShare("POST", link.URL)
	if code != 200 || !strings.Contains(body, "Why this request was refused") || !strings.Contains(body, "127.0.0.x") ||
		!strings.Contains(body, id) || !strings.Contains(body, "This was its last view.") {
		t.Fatalf("POST: %d %s", code, body)
	}
	for _, gone := range []string{"s3cr3t", "reset_token", "127.0.0.1", "curl/8.9.1"} {
		if strings.Contains(body, gone) {
			t.Errorf("the summary shows %q", gone)
		}
	}
	if code, _, body := e.openShare("POST", link.URL); code != http.StatusNotFound || !strings.Contains(body, "no longer valid") {
		t.Fatalf("second view of a one-time link: %d", code)
	}

	// Technical, any number of views, with a note.
	var tech ShareLink
	e.call("POST", "/v1/events/"+id+"/share", "admin", []byte(`{"detail":"technical","views":0,"note":"Hallo <b>Team</b>\n\nBitte prüfen."}`), &tech)
	for range 2 {
		code, _, body := e.openShare("POST", tech.URL)
		if code != 200 || !strings.Contains(body, "127.0.0.1") || !strings.Contains(body, "reset_token=…") ||
			!strings.Contains(body, "curl/8.9.1") || !strings.Contains(body, "Hallo &lt;b&gt;Team&lt;/b&gt;") || !strings.Contains(body, "<p>Bitte prüfen.</p>") {
			t.Fatalf("technical: %d %s", code, body)
		}
		if strings.Contains(body, "s3cr3t") {
			t.Fatal("the technical report shows a query value")
		}
	}

	// Withdrawn: gone on the spot.
	if code := e.call("DELETE", "/v1/shares/"+tech.ID, "admin", nil, nil); code != http.StatusNoContent {
		t.Fatalf("withdraw: %d", code)
	}
	if code, _, _ := e.openShare("POST", tech.URL); code != http.StatusNotFound {
		t.Fatalf("a withdrawn link: %d", code)
	}

	// Guessing costs reputation.
	before, _ := e.a.Edge.Tracker.Lookup(netip.MustParseAddr("127.0.0.1"))
	if code, _, _ := e.openShare("GET", "https://x/.tempeh/share/AAAAAAAAAAAAAAAAAAAAAA"); code != http.StatusNotFound {
		t.Fatalf("a guessed token: %d", code)
	}
	after, _ := e.a.Edge.Tracker.Lookup(netip.MustParseAddr("127.0.0.1"))
	if after.Penalty <= before.Penalty {
		t.Errorf("penalty %v -> %v", before.Penalty, after.Penalty)
	}
}

// A request to a name tempeh does not serve gets no link: the name is
// whoever registered it. And nobody opens more than a few links a minute.
func TestShareLinkLimits(t *testing.T) {
	e := setup(t)
	e.a.Edge.Shares, _ = state.NewShares("")
	e.call("POST", "/v1/hosts", "admin", []byte(`{"names": ["shop.example.com"]}`), nil)
	ask := func(host string) string {
		req, _ := http.NewRequest("GET", e.front.URL+"/", nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return e.a.Edge.Events.Recent(1, nil)[0].Request.ID
	}
	if code := e.call("POST", "/v1/events/"+ask("attacker.example")+"/share", "admin", nil, nil); code != http.StatusBadRequest {
		t.Errorf("a name not served: %d", code)
	}
	var link ShareLink
	if code := e.call("POST", "/v1/events/"+ask("SHOP.example.com.:8443")+"/share", "admin", []byte(`{"views":0}`), &link); code != http.StatusCreated ||
		!strings.HasPrefix(link.URL, "https://shop.example.com:8443/.tempeh/share/") {
		t.Fatalf("served: %d %s", code, link.URL)
	}
	codes := map[int]int{}
	for range 35 {
		code, _, _ := e.openShare("GET", link.URL)
		codes[code]++
	}
	if codes[http.StatusOK] != 30 || codes[http.StatusTooManyRequests] != 5 {
		t.Errorf("35 opens in a minute: %v", codes)
	}
}

// One link to the decisions a filter picks: a client's, here.
func TestShareManyLink(t *testing.T) {
	e := setup(t)
	e.a.Edge.Shares, _ = state.NewShares("")
	for _, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
		req, _ := http.NewRequest("GET", e.front.URL+p, nil)
		req.Host = "shop.example.com"
		req.Header.Set("User-Agent", "curl/8.9.1")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	for body, want := range map[string]int{
		`{}`:                                        http.StatusBadRequest, // nothing picks: never everything
		`{"filter":{"action":"block"}}`:             http.StatusBadRequest,
		`{"filter":{"evil":"1"}}`:                   http.StatusBadRequest,
		`{"filter":{"ip":"198.51.100.200"}}`:        http.StatusNotFound,
		`{"filter":{"status":"4xx"}}`:               http.StatusBadRequest, // only narrows: every 4xx is anyone's
		`{"filter":{"category":"tool"}}`:            http.StatusBadRequest,
		`{"filter":{"bot":"x","verified":"maybe"}}`: http.StatusBadRequest,
		`{"filter":{"bot":"ClaudeBot"}}`:            http.StatusNotFound, // picks, but none came
	} {
		if code := e.call("POST", "/v1/shares", "admin", []byte(body), nil); code != want {
			t.Errorf("%s: %d, want %d", body, code, want)
		}
	}
	var link ShareLink
	if code := e.call("POST", "/v1/shares", "admin", []byte(`{"filter":{"ip":"127.0.0.1"},"note":"All of yours.","views":0}`), &link); code != http.StatusCreated ||
		link.Count != 3 || link.Event != "" || link.Scope != "from 127.0.0.x" || !strings.HasPrefix(link.URL, "https://shop.example.com/.tempeh/share/") {
		t.Fatalf("%d %+v", code, link)
	}
	code, _, body := e.openShare("POST", link.URL)
	if code != 200 || !strings.Contains(body, "3 requests") || !strings.Contains(body, "The requests") ||
		!strings.Contains(body, "GET /wp-login.php") || !strings.Contains(body, "from 127.0.0.x") || strings.Contains(body, "127.0.0.1") {
		t.Fatalf("report: %d %s", code, body)
	}
	var list []state.ShareInfo
	e.call("GET", "/v1/shares", "reader", nil, &list)
	if len(list) != 1 || list[0].Count != 3 || list[0].Scope != "from 127.0.0.x" {
		t.Fatalf("list %+v", list)
	}

	// Past the old 50: every decision the filter picks is counted, the
	// same requests on one line with how often they came.
	for range 80 {
		req, _ := http.NewRequest("GET", e.front.URL+"/.env", nil)
		req.Host = "shop.example.com"
		req.Header.Set("User-Agent", "curl/8.9.1")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	if code := e.call("POST", "/v1/shares", "admin", []byte(`{"filter":{"ip":"127.0.0.1"},"views":0}`), &link); code != http.StatusCreated ||
		link.Count != 83 || link.Lines < 3 || link.Lines > 6 { // a rule that joins in later makes a line of its own
		t.Fatalf("83 decisions: %d %+v", code, link)
	}
	code, _, body = e.openShare("POST", link.URL)
	if code != 200 || !strings.Contains(body, "83 requests") || !regexp.MustCompile(`[0-9]{2} times`).MatchString(body) || !strings.Contains(body, "(the newest)") {
		t.Fatalf("grouped report: %d %s", code, body[strings.Index(body, "<main>"):])
	}
}

// Regression: with pseudonyms, a link picked by an address names the
// client by its pseudonym in its scope, which the link keeps, readers
// list, its page shows and the audit log records, never by the address.
func TestShareManyLinkPseudonymScope(t *testing.T) {
	e := setup(t)
	e.a.Edge.Shares, _ = state.NewShares("")
	e.a.Edge.Privacy, _ = privacy.New(nil)
	var audit bytes.Buffer
	e.a.Log = slog.New(slog.NewJSONHandler(&audit, nil))
	for _, p := range []string{"/.env", "/.git/config"} {
		req, _ := http.NewRequest("GET", e.front.URL+p, nil)
		req.Host = "shop.example.com"
		req.Header.Set("User-Agent", "curl/8.9.1")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	pseudonym := e.a.Edge.Privacy.Of("127.0.0.1")
	for _, detail := range []string{"technical", "summary"} {
		var link ShareLink
		if code := e.call("POST", "/v1/shares", "admin", []byte(`{"filter":{"ip":"127.0.0.1"},"detail":"`+detail+`","views":0}`), &link); code != http.StatusCreated ||
			link.Scope != "from "+pseudonym {
			t.Fatalf("%s: %d %+v", detail, code, link)
		}
		if _, _, body := e.openShare("POST", link.URL); strings.Contains(body, "127.0.0.") {
			t.Fatalf("%s: the page names the address", detail)
		}
	}
	var list []state.ShareInfo
	e.call("GET", "/v1/shares", "reader", nil, &list)
	for _, s := range list {
		if strings.Contains(s.Scope, "127.0.0.") {
			t.Fatalf("listed scope %q", s.Scope)
		}
	}
	// (remote is the operator's own address, not a visitor's.)
	for _, line := range strings.Split(strings.TrimSpace(audit.String()), "\n") {
		var rec map[string]any
		json.Unmarshal([]byte(line), &rec)
		if scope, _ := rec["scope"].(string); scope == "" || strings.Contains(scope, "127.0.0.") {
			t.Fatalf("the audit log's scope: %s", line)
		}
	}

	// An address written as a /32 or /128 is that address; a network or a
	// pattern of addresses without a field can match nothing under
	// pseudonyms, and is refused rather than kept in a scope as typed.
	for _, c := range []struct {
		q    string
		code int
	}{
		{`path:\"/.env\" OR client_ip:127.0.0.1/32`, http.StatusCreated},
		{`path:\"/.env\" OR 127.0.0.1/32`, http.StatusCreated},
		{`path:\"/.env\" OR ::ffff:127.0.0.1/128`, http.StatusCreated},
		{`path:\"/.env\" OR 127.0.0.1*`, http.StatusBadRequest},
		{`path:\"/.env\" OR 127.0.0.0/24`, http.StatusBadRequest},
		{`path:\"/.env\" OR client_ip:::ffff:127.0.0.0/120`, http.StatusBadRequest},
		// An address inside other text (pasted from a log, with a port, in a
		// phrase or a pattern) is refused too.
		{`path:\"/.env\" OR 127.0.0.1:443`, http.StatusBadRequest},
		{`path:\"/.env\" OR \"[::1]:443\"`, http.StatusBadRequest},
		{`path:\"/.env\" OR \"[::1]\"`, http.StatusBadRequest},
		{`path:\"/.env\" OR \"from 127.0.0.1\"`, http.StatusBadRequest},
		{`path:\"/.env\" OR 127.0.0.1/*`, http.StatusBadRequest},
		{`path:\"/.env\" OR *=127.0.0.1*`, http.StatusBadRequest},
		{`path:\"/.env\" OR 127.0.0.1\\*`, http.StatusBadRequest},
		{`path:\"/.env\" OR 127.000.000.001`, http.StatusBadRequest},
		{`path:\"/.env\" OR 127.0.0.1/33`, http.StatusBadRequest},
		{`path:\"/.env\" OR client_ip:\"127.0.0.1:443\"`, http.StatusBadRequest},
		{`path:\"/.env\" OR path:\"/127.0.0.1:443\"`, http.StatusCreated}, // in a field of its own: as typed
	} {
		for _, detail := range []string{"technical", "summary"} {
			var link ShareLink
			code := e.call("POST", "/v1/shares", "admin", []byte(`{"filter":{"q":"`+c.q+`"},"detail":"`+detail+`","views":0}`), &link)
			if code != c.code || c.code == http.StatusCreated && !strings.Contains(c.q, `path:\"/127`) && strings.Contains(link.Scope, "127.0.0.") || strings.Contains(link.Scope, "::1") {
				t.Errorf("%s, %s: %d %q", c.q, detail, code, link.Scope)
			}
		}
	}
}

// The page editor previews the shared link's pages, with a sample report.
func TestSharePreviews(t *testing.T) {
	e := setup(t)
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	for kind, want := range map[string]string{"share": "Open the report", "report": "Why this request was refused", "gone": "no longer valid"} {
		resp, err := http.Get(srv.URL + "/api/pages/preview?page=" + kind)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), want) || !strings.Contains(string(b), "data:image/svg") {
			t.Errorf("%s: %d %s", kind, resp.StatusCode, b)
		}
	}
}

// The shared link's previews follow the light/dark choice, as the other
// pages do.
func TestSharePreviewSchemes(t *testing.T) {
	e := setup(t)
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	for _, kind := range []string{"share", "report", "gone"} {
		for scheme, want := range map[string]string{"light": "color-scheme: light; --bg: #f9f6f2;", "dark": "color-scheme: dark; --bg: #0c0b08;"} {
			resp, err := http.Get(srv.URL + "/api/pages/preview?page=" + kind + "&scheme=" + scheme)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if !strings.Contains(string(b), want) || strings.Contains(string(b), "prefers-color-scheme") {
				t.Errorf("%s in %s: %s", kind, scheme, b)
			}
		}
	}
}

// A link to the decisions a query picks: a query that only leaves some
// out picks none, and the scope masks the addresses in it as it does ip=,
// or names them by pseudonym.
func TestShareManyLinkQuery(t *testing.T) {
	e := setup(t)
	e.a.Edge.Shares, _ = state.NewShares("")
	for _, p := range []string{"/.env", "/.git/config"} {
		req, _ := http.NewRequest("GET", e.front.URL+p, nil)
		req.Host = "shop.example.com"
		req.Header.Set("User-Agent", "curl/8.9.1")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	for _, q := range []string{"NOT bot:x", "-a -b", "*", "a OR *", "(a"} {
		body, _ := json.Marshal(map[string]any{"filter": map[string]string{"q": q}})
		if code := e.call("POST", "/v1/shares", "admin", body, nil); code != http.StatusBadRequest {
			t.Errorf("q=%s: %d", q, code)
		}
	}
	for q, scope := range map[string]string{
		"ip:127.0.0.1 AND curl":   `matching "ip:127.0.0.x AND curl"`,
		"127.0.0.1 AND path:/.*":  `matching "127.0.0.x AND path:/.*"`,
		"ip:127.0.0.1* AND curl":  `matching "ip:"127.0.0.*" AND curl"`,
		"ip:127.0.0.0/30 AND env": `matching "ip:127.0.0.x AND env"`,
	} {
		body, _ := json.Marshal(map[string]any{"filter": map[string]string{"q": q}, "views": 0})
		var link ShareLink
		if code := e.call("POST", "/v1/shares", "admin", body, &link); code != http.StatusCreated || link.Scope != scope {
			t.Errorf("q=%s: %d %q, want %q", q, code, link.Scope, scope)
		}
	}
	e.a.Edge.Privacy, _ = privacy.New(nil)
	req, _ := http.NewRequest("GET", e.front.URL+"/.env", nil)
	req.Host = "shop.example.com"
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
	var link ShareLink
	if code := e.call("POST", "/v1/shares", "admin", []byte(`{"filter":{"q":"ip:127.0.0.1"},"detail":"technical","views":0}`), &link); code != http.StatusCreated ||
		link.Scope != `matching "ip:`+e.a.Edge.Privacy.Of("127.0.0.1")+`"` {
		t.Errorf("with pseudonyms: %d %+v", code, link)
	}
}

// A summary masks an address written inside a word, as it masks one
// written alone.
func TestShareScopeMasksAddressInside(t *testing.T) {
	q := url.Values{"q": {`path:"/x" OR "from 203.0.113.7" OR 203.0.113.9:443 OR "[2001:db8::5]:8443"`}}
	s := shareScope(q, share.Summary)
	for _, raw := range []string{"203.0.113.7", "203.0.113.9", "2001:db8::5"} {
		if strings.Contains(s, raw) {
			t.Errorf("%q in %s", raw, s)
		}
	}
	if !strings.Contains(s, `"from `+share.Mask("203.0.113.7")+`"`) || !strings.Contains(s, share.Mask("203.0.113.9")+":443") {
		t.Errorf("%s", s)
	}
	if s := shareScope(q, share.Technical); !strings.Contains(s, "203.0.113.9:443") {
		t.Errorf("technical: %s", s)
	}
}

// An address a header field names is a client's as client_ip is: a
// summary masks it, and with pseudonyms it is matched as its pseudonym,
// while a network or a pattern of them can't be.
func TestShareHeaderAddresses(t *testing.T) {
	q := url.Values{"q": {`headers.x-forwarded-for:203.0.113.7 OR headers.x-real-ip:198.51.100.2* OR headers.forwarded:"for=192.0.2.60;proto=https" OR headers.user-agent:curl`}}
	s := shareScope(q, share.Summary)
	for _, raw := range []string{"203.0.113.7", "198.51.100.2", "192.0.2.60"} {
		if strings.Contains(s, raw) {
			t.Errorf("%q in %s", raw, s)
		}
	}
	if !strings.Contains(s, share.Mask("203.0.113.7")) || !strings.Contains(s, "headers.user-agent:curl") {
		t.Errorf("%s", s)
	}

	e := setup(t)
	e.a.Edge.Privacy, _ = privacy.New(nil)
	held, err := e.a.asHeld(url.Values{"q": {"headers.x-forwarded-for:203.0.113.7 headers.user-agent:203.0.113.7"}})
	if err != nil || held.Get("q") != "headers.x-forwarded-for:"+e.a.Edge.Privacy.Of("203.0.113.7")+" headers.user-agent:203.0.113.7" {
		t.Errorf("held: %q %v", held.Get("q"), err)
	}
	for _, bad := range []string{"headers.x-real-ip:198.51.100.*", "headers.cf-connecting-ip:198.51.100.0/24", `headers.forwarded:"for=192.0.2.60"`} {
		if _, err := e.a.asHeld(url.Values{"q": {bad}}); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
}
