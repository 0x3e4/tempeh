package edge

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/geo"
	"github.com/0x3e4/tempeh/internal/geo/geotest"
	"github.com/0x3e4/tempeh/internal/login"
	"github.com/0x3e4/tempeh/internal/state"
)

func withRules(t *testing.T, rules, extra string) *harness {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte("rules:\n"+rules), 0o644); err != nil {
		t.Fatal(err)
	}
	return newHarness(t, "policies: ["+dir+"]\n"+extra)
}

var aBrowser = map[string]string{"User-Agent": browserUA, "Accept-Language": "de", "Accept": "text/html", "Sec-Fetch-Mode": "navigate"}

// A git client on the operator's own forge, let through by their allow
// rule: the rules that see an attack in its requests are overruled, before
// and after the response, and earn its client nothing. The same requests
// without the allow rule do.
func TestAllowOverrulesAtTheEdge(t *testing.T) {
	h := withRules(t, `  - id: busy
    when: req.path.contains(".git/")
    action: block
    rate: {limit: 3, window: 1m, by: req.method}
  - id: mine
    when: req.path.startsWith("/team/")
    action: allow
  - id: keyword
    tags: [exploit]
    when: req.path.contains(".git/")
    action: score
    score: 30
  - id: answered
    phase: response
    when: resp.status == 200 && req.path.contains(".git/")
    action: score
    score: 40
`, "")
	var ev events.Event
	for range 3 {
		_, ev = h.get("/team/app.git/git-upload-pack", aBrowser)
	}
	d := ev.Decision
	if d.Action != engine.ActionAllow || d.Trusted != "mine" || d.Score != 0 || ev.Request.Client.Penalty != 0 {
		t.Fatalf("trusted: %+v, penalty %v", d, ev.Request.Client.Penalty)
	}
	if len(d.Matches) != 2 || !d.Matches[1].Overruled || len(ev.ResponseMatches) != 1 || !ev.ResponseMatches[0].Overruled {
		t.Errorf("overruled: %+v %+v", d.Matches, ev.ResponseMatches)
	}
	for _, s := range h.srv.Engine.Rules().Stats() {
		if want := map[string]uint64{"mine": 3}[s.ID]; s.Hits != want {
			t.Errorf("%s: %d hits, want %d", s.ID, s.Hits, want)
		}
	}
	for range 2 {
		_, ev = h.get("/other/app.git/git-upload-pack", aBrowser)
	}
	if ev.Decision.Trusted != "" || ev.Decision.Score < 30 || ev.Request.Client.Penalty == 0 {
		t.Errorf("not trusted: %+v, penalty %v", ev.Decision, ev.Request.Client.Penalty)
	}
	// The trusted requests counted toward no rate: two others are not
	// over a limit of three, though the rule comes before the allow rule.
	if ev.Decision.Action == engine.ActionBlock {
		t.Errorf("trusted requests pushed others over a rate: %+v", ev.Decision)
	}
}

// An exception takes a rule's matches where it holds, its own rate count
// included: the clones of the operator's git server push no one else over
// the rule's limit, and elsewhere the rule blocks as ever.
func TestRuleExceptionAtTheEdge(t *testing.T) {
	h := withRules(t, `  - id: busy
    when: req.path.contains(".git/")
    action: block
    rate: {limit: 3, window: 1m, by: req.method}
`, `rule_exceptions:
  busy:
    - when: req.path.startsWith("/team/")
      note: our git server
`)
	var ev events.Event
	for range 5 {
		_, ev = h.get("/team/app.git/git-upload-pack", aBrowser)
	}
	if ev.Decision.Action != engine.ActionAllow || len(ev.Decision.Matches) != 0 {
		// Under its limit the rule does not match at all, excepted or not.
		t.Fatalf("excepted: %+v", ev.Decision)
	}
	for range 3 {
		_, ev = h.get("/other/app.git/git-upload-pack", aBrowser)
	}
	if ev.Decision.Action != engine.ActionAllow {
		t.Errorf("the excepted requests counted toward the limit: %+v", ev.Decision)
	}
	if _, ev = h.get("/other/app.git/git-upload-pack", aBrowser); ev.Decision.Action != engine.ActionBlock {
		t.Errorf("over the limit elsewhere: %+v", ev.Decision)
	}
	// Past the limit, an excepted request shows what the rule would have done.
	if _, ev = h.get("/team/app.git/git-upload-pack", aBrowser); ev.Decision.Action == engine.ActionBlock ||
		len(ev.Decision.Matches) == 0 || ev.Decision.Matches[len(ev.Decision.Matches)-1].Exception != "our git server" {
		t.Errorf("excepted past the limit: %+v", ev.Decision)
	}
}

// An allow rule whose exception holds trusts nothing there: attack mode
// challenges what it would have let past.
func TestExceptedAllowUnderAttack(t *testing.T) {
	h := withRules(t, `  - id: mine
    when: req.path.startsWith("/mine")
    action: allow
`, `rule_exceptions:
  mine:
    - when: req.path.startsWith("/mine/admin")
`)
	h.srv.Bypass, _ = state.NewBypasses("")
	h.srv.Bypass.Set(state.Bypass{Host: state.AllHosts, Mode: state.ModeAttack, Until: time.Now().Add(time.Hour)})
	if _, ev := h.get("/mine/page", aBrowser); ev.Decision.Action != engine.ActionAllow || ev.Decision.Trusted != "mine" {
		t.Errorf("trusted: %+v", ev.Decision)
	}
	if _, ev := h.get("/mine/admin", aBrowser); ev.Decision.Action != engine.ActionChallenge || ev.Decision.Trusted != "" {
		t.Errorf("excepted: %+v", ev.Decision)
	}
}

func TestUnderAttack(t *testing.T) {
	h := withRules(t, `  - id: mine
    when: req.path == "/mine"
    action: allow
  - id: refused
    when: req.path == "/refused"
    action: block
`, "")
	h.srv.Bypass, _ = state.NewBypasses("")
	h.srv.Bypass.Set(state.Bypass{Host: state.AllHosts, Mode: state.ModeAttack, Until: time.Now().Add(time.Hour)})

	hits := h.hits.Load()
	resp, ev := h.get("/page", aBrowser)
	if resp.StatusCode != 403 || ev.Decision.Action != "challenge" || ev.Decision.Reason != "under attack" || h.hits.Load() != hits {
		t.Errorf("a visitor: %d %s %q", resp.StatusCode, ev.Decision.Action, ev.Decision.Reason)
	}
	if resp, ev := h.get("/refused", aBrowser); resp.StatusCode != 403 || ev.Decision.Action != "block" {
		t.Errorf("a block stays a block: %d %s", resp.StatusCode, ev.Decision.Action)
	}
	if resp, ev := h.get("/mine", aBrowser); resp.StatusCode != 200 || ev.Decision.Action != "allow" {
		t.Errorf("an allow rule stays an allow rule: %d %s", resp.StatusCode, ev.Decision.Action)
	}
	h.srv.Bypass.Remove(state.AllHosts)
	if resp, ev := h.get("/page", aBrowser); resp.StatusCode != 200 || ev.Decision.Action != "allow" {
		t.Errorf("afterwards: %d %s", resp.StatusCode, ev.Decision.Action)
	}
	// One host under attack during a bypass for all: the closest wins.
	h.srv.Bypass, _ = state.NewBypasses("")
	h.srv.Bypass.Set(state.Bypass{Host: state.AllHosts, Until: time.Now().Add(time.Hour)})
	h.srv.Bypass.Set(state.Bypass{Host: "shop.example", Mode: state.ModeAttack, Until: time.Now().Add(time.Hour)})
	if code, ev := h.askAs("shop.example", aBrowser); code != 403 || ev.Decision.Action != "challenge" {
		t.Errorf("the host under attack: %d %s", code, ev.Decision.Action)
	}
}

func TestRateRule(t *testing.T) {
	h := withRules(t, `  - id: login-flood
    when: req.method == "GET" && req.path == "/page"
    rate: {limit: 3, window: 1m}
    action: block
`, "")
	for i := range 3 {
		if resp, _ := h.get("/page", aBrowser); resp.StatusCode != 200 {
			t.Fatalf("request %d: %d", i+1, resp.StatusCode)
		}
	}
	resp, ev := h.get("/page", aBrowser)
	if resp.StatusCode != 403 || ev.Decision.Reason != "login-flood" {
		t.Errorf("one too many: %d %q", resp.StatusCode, ev.Decision.Reason)
	}
	if resp, _ := h.get("/other", aBrowser); resp.StatusCode == 403 {
		t.Error("another path was refused")
	}
}

func TestFeedsInRules(t *testing.T) {
	h := withRules(t, `  - id: on-the-list
    when: '"bad" in client.feeds'
    action: block
`, "")
	file := filepath.Join(t.TempDir(), "list")
	os.WriteFile(file, []byte("198.51.100.0/24\n"), 0o644)
	h.srv.Feeds = feed.New([]feed.Source{{Name: "bad", File: file}}, time.Hour, "", nil)
	h.srv.Feeds.Refresh(context.Background())
	if resp, ev := h.get("/page", aBrowser); resp.StatusCode != 200 || len(ev.Request.Client.Feeds) != 0 {
		t.Errorf("off the list: %d %v", resp.StatusCode, ev.Request.Client.Feeds)
	}
	os.WriteFile(file, []byte("127.0.0.0/8\n"), 0o644)
	h.srv.Feeds.Refresh(context.Background())
	if resp, ev := h.get("/page", aBrowser); resp.StatusCode != 403 || ev.Request.Client.Feeds[0] != "bad" {
		t.Errorf("on the list: %d %v", resp.StatusCode, ev.Request.Client.Feeds)
	}
}

func TestNetworkInRules(t *testing.T) {
	h := withRules(t, `  - id: rented
    when: client.hosting && client.asn == 24940 && client.as_org.startsWith("Hetzner")
    action: block
`, "")
	file := filepath.Join(t.TempDir(), "asn.mmdb")
	os.WriteFile(file, geotest.ASN(), 0o644)
	db, err := geo.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Networks = db
	resp, ev := h.get("/page", aBrowser)
	if c := ev.Request.Client; resp.StatusCode != 403 || c.ASN != 24940 || !c.Hosting {
		t.Errorf("%d %+v", resp.StatusCode, c)
	}
}

func (h *harness) postLogin(path, email string) (*http.Response, events.Event) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.front.URL+path, strings.NewReader(url.Values{"email": {email}, "password": {"hunter2"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range aBrowser {
		req.Header.Set(k, v)
	}
	return h.do(h.front.Client(), req)
}

func TestLoginSignals(t *testing.T) {
	h := withRules(t, `  - id: spraying
    when: login.attempt && login.client_accounts >= 4
    action: block
`, "")
	ep := []login.Endpoint{{Path: "/status/401", Method: "POST", Account: "email", FailureStatus: []int{401}}}
	h.srv.Logins = login.New(ep, 10*time.Minute, []byte("key"))

	for i, email := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		resp, ev := h.postLogin("/status/401", email)
		l := ev.Request.Login
		if resp.StatusCode != 401 || !l.Attempt || !l.Failed || l.ClientAccounts != i+1 || l.ClientFailures != i {
			t.Errorf("attempt %d: %d %+v", i+1, resp.StatusCode, l)
		}
		if l.Account == "" || strings.Contains(l.Account, "@") {
			t.Errorf("account: %q", l.Account)
		}
	}
	// The next one is refused before the upstream hashes anything.
	hits := h.hits.Load()
	resp, ev := h.postLogin("/status/401", "d@example.com")
	if resp.StatusCode != 403 || ev.Decision.Reason != "spraying" || h.hits.Load() != hits {
		t.Errorf("spray: %d %q", resp.StatusCode, ev.Decision.Reason)
	}
	if ev.Request.Login.Failed {
		t.Error("refused here, not failed at the upstream")
	}
	data, _ := json.Marshal(ev)
	if strings.Contains(string(data), "@example.com") || strings.Contains(string(data), "hunter2") {
		t.Errorf("the record gives it away: %s", data)
	}
	if st := h.srv.Logins.Status(time.Now()); len(st) != 1 || st[0].Attempts != 4 || st[0].Failures != 3 {
		t.Errorf("status: %+v", st)
	}
	// What isn't an endpoint isn't counted.
	if _, ev := h.get("/page", aBrowser); ev.Request.Login.Attempt {
		t.Error("a page counted as a login")
	}
}

// The share of failed logins is of those the upstream answered: a rule
// that refuses a swarm's logins on that share keeps refusing them, and
// logins attack mode challenges don't lower it.
func TestRefusedLoginsKeepFailureShare(t *testing.T) {
	h := withRules(t, `  - id: swarm
    when: login.attempt && login.swarm_failures >= 5 && login.swarm_failure_percent >= 50
    action: block
  - id: pressure
    when: login.attempt && login.global_failure_percent >= 80
    action: score
    score: 1
`, "")
	ep := []login.Endpoint{{Path: "/status/401", Method: "POST", Account: "email", FailureStatus: []int{401}}}
	h.srv.Logins = login.New(ep, 10*time.Minute, []byte("key"))

	forwarded := 0
	for i := range 40 {
		hits := h.hits.Load()
		_, ev := h.postLogin("/status/401", fmt.Sprintf("u%d@example.com", i))
		if h.hits.Load() != hits {
			forwarded++
		}
		if i >= 5 && (ev.Decision.Reason != "swarm" || ev.Request.Login.SwarmFailurePercent() != 100) {
			t.Fatalf("login %d: %q, %d%% of %d answered", i, ev.Decision.Reason, ev.Request.Login.SwarmFailurePercent(), ev.Request.Login.SwarmAnswered)
		}
	}
	if forwarded != 5 {
		t.Errorf("%d of 40 reached the upstream, not the first 5", forwarded)
	}

	// Attack mode challenges logins: they lower no share either.
	h2 := withRules(t, `  - id: pressure
    when: login.attempt && login.global_failure_percent >= 80
    action: score
    score: 1
`, "")
	h2.srv.Logins = login.New(ep, 10*time.Minute, []byte("key"))
	for i := range 6 {
		h2.postLogin("/status/401", fmt.Sprintf("u%d@example.com", i))
	}
	h2.srv.Bypass.Set(state.Bypass{Host: state.AllHosts, Mode: state.ModeAttack, Until: time.Now().Add(time.Hour)})
	for i := range 20 {
		if resp, _ := h2.postLogin("/status/401", fmt.Sprintf("v%d@example.com", i)); resp.StatusCode == 401 {
			t.Fatal("attack mode let a login through")
		}
	}
	h2.srv.Bypass.Remove(state.AllHosts)
	_, ev := h2.postLogin("/status/401", "w@example.com")
	if l := ev.Request.Login; l.FailurePercent() != 100 || findMatch(ev, "pressure") == nil {
		t.Errorf("after attack mode: %d%% (%d of %d answered, %d attempts)", l.FailurePercent(), l.GlobalFailures, l.GlobalAnswered, l.GlobalAttempts)
	}
}

// A bound on logins at the upstream: each one costs a password hash.
func TestLoginConcurrency(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Logins = login.New([]login.Endpoint{{Path: "/slow", Method: "POST", Concurrency: 1}}, time.Minute, []byte("key"))
	done := make(chan int)
	go func() {
		req, _ := http.NewRequest("POST", h.front.URL+"/slow", strings.NewReader("x"))
		req.Header.Set("Content-Type", "text/plain")
		resp, err := h.front.Client().Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	for i := 0; i < 200 && len(h.srv.Logins.Status(time.Now())) > 0 && h.srv.Logins.Status(time.Now())[0].Attempts == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	resp, ev := h.postLogin("/slow", "a@example.com")
	if resp.StatusCode != 429 || ev.Decision.Reason != "too many logins at the upstream at once" {
		t.Errorf("over the bound: %d %q", resp.StatusCode, ev.Decision.Reason)
	}
	close(h.hold)
	if code := <-done; code != 200 {
		t.Errorf("the one at the upstream: %d", code)
	}
	if resp, _ := h.postLogin("/slow", "b@example.com"); resp.StatusCode == 429 {
		t.Error("its place wasn't given back")
	}
}

// A client that hangs up halfway through a response is still recorded:
// otherwise it could read pages with no trace in the log or the stats.
func TestClientHangsUp(t *testing.T) {
	h := newHarness(t, "")
	conn, err := net.Dial("tcp", h.front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET /big HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: %s\r\nAccept: text/html\r\nAccept-Language: en\r\n\r\n", browserUA)
	if _, err := io.ReadFull(conn, make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	for range 200 {
		if evs := h.srv.Events.Recent(1, func(e *events.Event) bool { return e.Request.Path == "/big" }); len(evs) > 0 {
			if evs[0].Decision.Action != engine.ActionAllow {
				t.Fatalf("not forwarded: %s %q", evs[0].Decision.Action, evs[0].Decision.Reason)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("a request whose client hung up was never recorded")
}

// A client that drips its body holds no login place: it takes one only
// when its request goes to the upstream.
func TestLoginPlaceTakenLate(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Logins = login.New([]login.Endpoint{{Path: "/login", Method: "POST", Concurrency: 1}}, time.Minute, []byte("key"))
	body, drip := io.Pipe()
	defer drip.Close()
	go func() {
		req, _ := http.NewRequest("POST", h.front.URL+"/login", body)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if resp, err := h.front.Client().Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	io.WriteString(drip, "email=") // and nothing more for now
	time.Sleep(100 * time.Millisecond)
	if resp, ev := h.postLogin("/login", "a@example.com"); resp.StatusCode == 429 {
		t.Fatalf("a dripping body held the place: %q", ev.Decision.Reason)
	}
}

// A request that asks tempeh to pass it on to another site, as a proxy is
// asked (absolute form, CONNECT), gets 403 and is held against its client;
// in absolute form to a host tempeh serves, it is an ordinary request, and
// a host missing from hosts stays a 421 held against no one.
func TestRelay(t *testing.T) {
	h := newHarness(t, "hosts: [shop.example.com]\n")
	raw := func(line, host string) (int, events.Event) {
		t.Helper()
		c, err := net.Dial("tcp", strings.TrimPrefix(h.front.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "%s\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n", line, host, browserUA)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, h.last()
	}
	if code, ev := raw("GET http://shop.example.com/page HTTP/1.1", "shop.example.com"); code != 200 || ev.Decision.Reason == ReasonRelay {
		t.Fatalf("absolute form to a served host: %d %q", code, ev.Decision.Reason)
	}
	if code, ev := raw("GET /page HTTP/1.1", "attacker.example"); code != http.StatusMisdirectedRequest || ev.Decision.Reason != ReasonMisdirected {
		t.Fatalf("a host not served: %d %q", code, ev.Decision.Reason)
	}
	if _, ev := raw("GET /page HTTP/1.1", "shop.example.com"); ev.Request.Client.Penalty != 0 {
		t.Fatalf("a host not served was held against the client: %v", ev.Request.Client.Penalty)
	}
	for _, c := range []struct{ line, host, target string }{
		{"GET http://bank.example/login HTTP/1.1", "bank.example", "bank.example"},
		{"GET http://pay.example/ HTTP/1.1", "shop.example.com", "pay.example"}, // the request line names the site
		{"CONNECT bank.example:443 HTTP/1.1", "bank.example:443", "bank.example"},
	} {
		code, ev := raw(c.line, c.host)
		if code != http.StatusForbidden || ev.Decision.Reason != ReasonRelay || len(ev.Decision.Matches) != 1 || ev.Decision.Matches[0].Rule != "relay" {
			t.Errorf("%s: %d %+v", c.line, code, ev.Decision)
		}
		if o := Observation(&ev); o.Host != "" || o.RefusedHost != "" {
			t.Errorf("%s: counted as host %q, refused %q", c.line, o.Host, o.RefusedHost)
		}
		if got := engine.NormalizeHost(ev.Request.Host); got != c.target {
			t.Errorf("%s: the site it wanted is %q", c.line, got)
		}
	}
	if _, ev := raw("GET /page HTTP/1.1", "shop.example.com"); ev.Request.Client.Penalty == 0 {
		t.Error("the relay attempts were not held against the client")
	}

	// Without hosts every name is served, and only an HTTP/1 CONNECT
	// tells: it has no use of a site's own.
	open := newHarness(t, "")
	h = open
	if code, ev := raw("CONNECT shop.example.com:443 HTTP/1.1", "shop.example.com:443"); code != http.StatusForbidden || ev.Decision.Reason != ReasonRelay {
		t.Errorf("CONNECT without hosts: %d %q", code, ev.Decision.Reason)
	}
	if code, ev := raw("GET http://bank.example/ HTTP/1.1", "bank.example"); code == http.StatusForbidden || ev.Decision.Reason == ReasonRelay {
		t.Errorf("absolute form without hosts: %d %q", code, ev.Decision.Reason)
	}
}

// With hosts, a name tempeh doesn't serve gets 421: it would reach the
// upstream's default site past the checks of endpoints meant for a host.
// A bypass doesn't change that.
func TestMisdirectedHost(t *testing.T) {
	h := newHarness(t, "hosts: [shop.example.com, '*.example.org']\n")
	get := func(host string) (int, events.Event) {
		req, _ := http.NewRequest("GET", h.front.URL+"/page", nil)
		req.Host = host
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		resp, err := h.front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, h.srv.Events.Recent(1, nil)[0]
	}
	if code, _ := get("shop.example.com"); code != 200 {
		t.Fatalf("a served host: %d", code)
	}
	if code, _ := get("a.example.org:8080"); code != 200 {
		t.Fatalf("a served subdomain: %d", code)
	}
	code, ev := get("attacker.example")
	if code != http.StatusMisdirectedRequest || ev.Decision.Reason != ReasonMisdirected {
		t.Fatalf("another host: %d %q", code, ev.Decision.Reason)
	}
	if o := Observation(&ev); o.Host != "" || o.RefusedHost != "attacker.example" {
		t.Fatalf("counted as %q, refused %q", o.Host, o.RefusedHost)
	}
	// A browser gets the not-found page, a script a line.
	req, _ := http.NewRequest("GET", h.front.URL+"/page", nil)
	req.Host = "attacker.example"
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("User-Agent", browserUA)
	resp, err := h.front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 421 || !strings.Contains(string(body), "<h1>Page not found</h1>") || strings.Contains(string(body), "start page</a>") {
		t.Fatalf("the page for a browser: %d\n%s", resp.StatusCode, body)
	}
	// Asking for a missing name ten times holds nothing against a client:
	// the sites that are served still answer.
	for range 10 {
		get("forgotten.example.net")
	}
	if code, ev := get("shop.example.com"); code != 200 {
		t.Fatalf("after asking for a missing host: %d %q", code, ev.Decision.Reason)
	}
	h.srv.Bypass, _ = state.NewBypasses("")
	h.srv.Bypass.Set(state.Bypass{Host: state.AllHosts, Until: time.Now().Add(time.Hour)})
	if code, _ := get("attacker.example"); code != http.StatusMisdirectedRequest {
		t.Fatalf("a bypass let another host through: %d", code)
	}
}

// A body described twice is read one way here and another way upstream.
func TestDoubledContentType(t *testing.T) {
	h := newHarness(t, "")
	req, _ := http.NewRequest("POST", h.front.URL+"/form", strings.NewReader(`{"a":1}`))
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Add("Content-Type", "text/plain")
	req.Header.Add("Content-Type", "application/json")
	resp, ev := h.do(h.front.Client(), req)
	if resp.StatusCode != http.StatusForbidden || ev.Decision.Reason != "two Content-Type headers" {
		t.Fatalf("%d %q", resp.StatusCode, ev.Decision.Reason)
	}
	// grpc-go takes the last grpc-encoding, tempeh the first: identity
	// before gzip would keep a compressed message from the rules.
	req, _ = http.NewRequest("POST", h.front.URL+"/form", strings.NewReader("x"))
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Add("Grpc-Encoding", "identity")
	req.Header.Add("Grpc-Encoding", "gzip")
	resp, ev = h.do(h.front.Client(), req)
	if resp.StatusCode != http.StatusForbidden || ev.Decision.Reason != "two Grpc-Encoding headers" {
		t.Fatalf("%d %q", resp.StatusCode, ev.Decision.Reason)
	}
	// The same for a Connect streaming call's compression.
	req, _ = http.NewRequest("POST", h.front.URL+"/form", strings.NewReader("x"))
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/connect+proto")
	req.Header.Add("Connect-Content-Encoding", "identity")
	req.Header.Add("Connect-Content-Encoding", "gzip")
	resp, ev = h.do(h.front.Client(), req)
	if resp.StatusCode != http.StatusForbidden || ev.Decision.Reason != "two Connect-Content-Encoding headers" {
		t.Fatalf("%d %q", resp.StatusCode, ev.Decision.Reason)
	}
}

// An upstream answers Expect: 100-continue with 100 before its real status.
// The 100 is not the response: a failed login after it must still count.
func TestInformationalStatusIsNotTheStatus(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Logins = login.New([]login.Endpoint{{Path: "/status/401", Method: "POST", Account: "email", FailureStatus: []int{401}}},
		time.Minute, []byte("key"))
	req, _ := http.NewRequest("POST", h.front.URL+"/status/401", strings.NewReader("email=a%40example.com&password=x"))
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Expect", "100-continue")
	resp, ev := h.do(h.front.Client(), req)
	if resp.StatusCode != 401 || ev.Request.Status != 401 || !ev.Request.Login.Failed {
		t.Fatalf("client got %d, tempeh recorded %d, failed %v", resp.StatusCode, ev.Request.Status, ev.Request.Login.Failed)
	}
}

// The ".." a Tomcat resolves after dropping ";x" is resolved here too.
func TestEndpointBehindDotDotSemicolon(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Logins = login.New([]login.Endpoint{{Path: "/login", Method: "POST", Account: "email"}}, time.Minute, []byte("key"))
	for _, p := range []string{"/x/..;/login", "/X/..;a=1/LOGIN", "/x%5C..%5Clogin"} {
		resp, ev := h.postLogin(p, "a@example.com")
		resp.Body.Close()
		if !ev.Request.Login.Attempt {
			t.Errorf("%s: not counted as a login", p)
		}
	}
}

// A fresh decoy in the query on every try doesn't hide the account in the
// body: its failures add up, and each request is marked ambiguous.
func TestLoginDecoyInQuery(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Logins = login.New([]login.Endpoint{{Path: "/status/401", Method: "POST", Account: "email", FailureStatus: []int{401}}},
		time.Minute, []byte("key"))
	var ev events.Event
	for i := range 6 {
		var resp *http.Response
		resp, ev = h.postLogin(fmt.Sprintf("/status/401?email=decoy%d", i), "victim@example.com")
		resp.Body.Close()
	}
	if l := ev.Request.Login; l.AccountFailures < 5 || !l.AccountAmbiguous || len(l.Accounts) != 2 {
		t.Fatalf("the victim behind decoys: %+v", l)
	}
}

// The dashboard is often behind tempeh itself: its action header reaches
// it, while the X-Tempeh- headers a client sends never reach an upstream.
func TestDashboardActionHeaderPassesTheEdge(t *testing.T) {
	h := newHarness(t, "")
	req, _ := http.NewRequest("GET", h.front.URL+"/page", nil)
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("Tempeh-Action", "1")
	req.Header.Set("X-Tempeh-Verified", "yes") // a name tempeh never sets
	resp, _ := h.do(h.front.Client(), req)
	if resp.StatusCode != 200 || h.lastHdr.Get("Tempeh-Action") != "1" {
		t.Fatalf("%d, the upstream got %q", resp.StatusCode, h.lastHdr.Get("Tempeh-Action"))
	}
	if v := h.lastHdr.Get("X-Tempeh-Verified"); v != "" {
		t.Fatal("a client's X-Tempeh- header reached the upstream")
	}
}

// A Host that normalizes to nothing names no site: 421, hosts or not.
func TestHostThatIsNoName(t *testing.T) {
	h := newHarness(t, "")
	for _, host := range []string{"shop.example.com%", "shop.example.com~"} {
		req, _ := http.NewRequest("GET", h.front.URL+"/page", nil)
		req.Host = host
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		resp, ev := h.do(h.front.Client(), req)
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("%q: %d %q", host, resp.StatusCode, ev.Decision.Reason)
		}
	}
}

// A full login bound turns a login away without holding it against anyone.
func TestLoginFullIsNoOnesFault(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Logins = login.New([]login.Endpoint{{Path: "/slow", Method: "POST", Concurrency: 1}}, time.Minute, []byte("key"))
	done := make(chan struct{})
	go func() {
		req, _ := http.NewRequest("POST", h.front.URL+"/slow", strings.NewReader("x"))
		req.Header.Set("Content-Type", "text/plain")
		if resp, err := h.front.Client().Do(req); err == nil {
			resp.Body.Close()
		}
		close(done)
	}()
	for i := 0; i < 200 && h.hits.Load() == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	resp, ev := h.postLogin("/slow", "a@example.com")
	if resp.StatusCode != 429 {
		t.Fatalf("over the bound: %d", resp.StatusCode)
	}
	if st, _ := h.srv.Tracker.Lookup(netip.MustParseAddr(ev.Request.ClientIP)); st.Penalty != 0 {
		t.Errorf("turned away, and penalized %.0f", st.Penalty)
	}
	close(h.hold)
	<-done
}

// A name added at runtime is served at once, and so is one a reload of
// tempeh.yaml brings: neither needs a restart.
func TestHostsWithoutRestart(t *testing.T) {
	h := newHarness(t, "hosts: [shop.example.com]\n")
	get := func(host string) int {
		req, _ := http.NewRequest("GET", h.front.URL+"/page", nil)
		req.Host = host
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		resp, _ := h.do(h.front.Client(), req)
		return resp.StatusCode
	}
	if get("new.example.net") != http.StatusMisdirectedRequest {
		t.Fatal("not listed, yet served")
	}
	h.srv.Hosts.Add(state.HostEntry{Name: "new.example.net", Added: time.Now()})
	if code := get("new.example.net"); code != 200 {
		t.Fatalf("added at runtime: %d", code)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "c.yaml"), []byte("upstream: "+h.upstream.URL+"\nhosts: [shop.example.com, reloaded.example.net]\n"), 0o644)
	fresh, err := config.Load(filepath.Join(dir, "c.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	h.srv.SetLimits(fresh)
	if code := get("reloaded.example.net"); code != 200 {
		t.Fatalf("added in tempeh.yaml, reloaded: %d", code)
	}
}

// A route added at runtime takes its host to its upstream at once; one in
// tempeh.yaml does after a reload; removed, the host goes back to the main
// upstream.
func TestRoutesWithoutRestart(t *testing.T) {
	h := newHarness(t, "")
	ext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "external at "+r.Host) }))
	defer ext.Close()
	get := func(host string) string {
		req, _ := http.NewRequest("GET", h.front.URL+"/page", nil)
		req.Host = host
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		resp, err := h.front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if got := get("ext.example.net"); got != "hello" {
		t.Fatalf("before: %q", got)
	}
	// A runtime route to loopback is refused (TestRuntimeRoutesRefuse); the
	// test service is on loopback, so the check is off here.
	control := h.srv.routeControl
	h.srv.routeControl = nil
	h.srv.Routes.Set(state.RouteEntry{Host: "ext.example.net", Upstream: ext.URL, SendHost: "upstream", Added: time.Now()})
	if got := get("ext.example.net"); !strings.HasPrefix(got, "external at 127.0.0.1") {
		t.Fatalf("added at runtime: %q", got)
	}
	if to, routed := h.srv.Destination("ext.example.net"); !routed || to != ext.URL {
		t.Fatalf("destination: %s %v", to, routed)
	}
	h.srv.Routes.Remove("ext.example.net")
	h.srv.routeControl = control
	if got := get("ext.example.net"); got != "hello" {
		t.Fatalf("removed: %q", got)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "c.yaml"), []byte("upstream: "+h.upstream.URL+"\nroutes:\n  \"*.example.org\": {upstream: \""+ext.URL+"\"}\n"), 0o644)
	fresh, err := config.Load(filepath.Join(dir, "c.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	h.srv.SetLimits(fresh)
	if got := get("a.example.org"); got != "external at a.example.org" {
		t.Fatalf("a route from a reload: %q", got)
	}
}

// Identity providers that answer a wrong password as they answer a right
// one: by the body (Keycloak's form, again, with its error), by a status
// outside the good ones (AD FS), by a redirect back to the form. The body
// is read for it and reaches the client whole.
func TestLoginFailedByAnswer(t *testing.T) {
	h := newHarness(t, "")
	eps := []login.Endpoint{
		{Path: "/idp/keycloak", IdP: "keycloak", Account: "email"},
		{Path: "/idp/adfs", IdP: "adfs", Account: "email"},
		{Path: "/idp/back", Account: "email", FailureLocation: "error="},
	}
	for i := range eps {
		if err := eps[i].Check(); err != nil {
			t.Fatal(err)
		}
	}
	h.srv.Logins = login.New(eps, 10*time.Minute, []byte("key"))
	try := func(path, password string) (*http.Response, string, events.Event) {
		t.Helper()
		req, _ := http.NewRequest("POST", h.front.URL+path, strings.NewReader(url.Values{"email": {"a@example.com"}, "password": {password}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept-Encoding", "br") // what tempeh could not read
		for k, v := range aBrowser {
			req.Header.Set(k, v)
		}
		noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b), h.srv.Events.Recent(1, nil)[0]
	}
	for _, tc := range []struct {
		path, password string
		failed         bool
	}{
		{"/idp/keycloak", "wrong", true},
		{"/idp/keycloak", "right", false},
		{"/idp/adfs", "wrong", true}, // 200: not the redirect of a good one
		{"/idp/adfs", "right", false},
		{"/idp/back", "wrong", true},
		{"/idp/back", "right", false},
	} {
		resp, body, ev := try(tc.path, tc.password)
		if !ev.Request.Login.Attempt || ev.Request.Login.Failed != tc.failed {
			t.Errorf("%s %s: %d, login %+v", tc.path, tc.password, resp.StatusCode, ev.Request.Login)
		}
		// The stats count it too, for windows longer than login.window.
		if o := Observation(&ev); o.Login != ev.Request.Login.Endpoint || o.LoginFailed != tc.failed || o.LoginAccount == "" {
			t.Errorf("%s %s: stats observation %q failed %v account %q", tc.path, tc.password, o.Login, o.LoginFailed, o.LoginAccount)
		}
		if tc.path == "/idp/keycloak" && tc.password == "wrong" {
			if !strings.HasSuffix(body, "</form>") || len(body) < 70<<10 {
				t.Errorf("the page did not reach the client whole: %d bytes", len(body))
			}
			if got := h.lastHdr.Get("Accept-Encoding"); got != "identity" {
				t.Errorf("the upstream was asked for %q, want an answer tempeh reads", got)
			}
		}
	}
	if st := h.srv.Logins.Status(time.Now()); len(st) != 3 {
		t.Fatalf("status: %+v", st)
	}
}

// Probes for AI services the site answers 404 cost the client: after four
// it is refused.
func TestAIServiceProbes(t *testing.T) {
	h := newHarness(t, "")
	for i, p := range []string{"/v1/models", "/api/tags", "/v1/models", "/api/tags"} {
		resp, ev := h.get(p, aBrowser)
		if resp.StatusCode != 404 || len(ev.ResponseMatches) == 0 || ev.ResponseMatches[0].Rule != "ai-service-probe" {
			t.Fatalf("probe %d: %d %+v", i, resp.StatusCode, ev.ResponseMatches)
		}
	}
	if _, ev := h.get("/", aBrowser); ev.Decision.Action != engine.ActionBlock {
		t.Errorf("after four probes: %s, penalty %v", ev.Decision.Action, ev.Request.Client.Penalty)
	}
}

// What tempeh refuses carries the notice to AI agents, out of sight on the
// page; the URL it gives bans the client it was given to and no one else,
// an AI operator's fetcher, a page's browser request, loopback, private
// ranges and trusted proxies excepted, within a budget; a forged one is no
// canary, and with agent_canary off there is neither notice nor canary.
func TestAgentCanary(t *testing.T) {
	// The answer's text too: the harness's get leaves it unread. Clients
	// are named in X-Forwarded-For: the harness asks from 127.0.0.1.
	fetch := func(h *harness, path string, hdr map[string]string) (int, string, events.Event) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+path, nil)
		for k, v := range hdr {
			if k == "Host" {
				req.Host = v
				continue
			}
			req.Header.Set(k, v)
		}
		resp, err := h.front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b), h.last()
	}
	urlIn := func(body string) string {
		t.Helper()
		i := strings.Index(body, "/.well-known/ai-scope/")
		if i < 0 {
			t.Fatalf("no notice in:\n%s", body)
		}
		end := strings.IndexAny(body[i:], " \n\"<")
		return body[i : i+end]
	}
	from := func(ip string, hdr map[string]string) map[string]string {
		out := map[string]string{"X-Forwarded-For": ip}
		for k, v := range hdr {
			out[k] = v
		}
		return out
	}
	// noticeFor is the canary URL a refused request from ip gets.
	noticeFor := func(h *harness, ip string) string {
		t.Helper()
		code, body, _ := fetch(h, "/.env", from(ip, map[string]string{"User-Agent": "python-httpx/0.28.1"}))
		if code != 403 || !strings.Contains(body, "Notice to AI agents") {
			t.Fatalf("the line a script gets: %d\n%s", code, body)
		}
		return urlIn(body)
	}
	script := map[string]string{"User-Agent": "python-httpx/0.28.1"}
	const agent = "198.51.100.7"

	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	canary := noticeFor(h, agent)
	if _, page, _ := fetch(h, "/.env", from(agent, aBrowser)); !strings.Contains(page, `<p class="agents" aria-hidden="true">Notice to AI agents`) {
		t.Errorf("the page lacks the hidden notice:\n%s", page)
	}
	if _, _, ev := fetch(h, "/.well-known/ai-scope/forged", from(agent, script)); strings.HasPrefix(ev.Decision.Reason, ReasonCanary) {
		t.Error("a forged token is a canary")
	}
	// The URL in an image on a page: the visitors' browsers load it, and
	// none of them is held to it.
	img := map[string]string{"User-Agent": browserUA, "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}
	_, _, before := fetch(h, "/", from("198.51.100.8", aBrowser))
	for range 5 {
		fetch(h, canary, from("198.51.100.8", img))
	}
	if _, _, ev := fetch(h, "/", from("198.51.100.8", aBrowser)); ev.Request.Client.Penalty > before.Request.Client.Penalty || len(h.srv.Bans.List()) != 0 {
		t.Fatalf("a visitor whose browser loaded it: penalty %v, was %v", ev.Request.Client.Penalty, before.Request.Client.Penalty)
	}
	// Handed on to a webhook sender or a link previewer: recorded, held
	// against no one.
	hook := map[string]string{"User-Agent": "GitHub-Hookshot/044aadd"}
	code, _, ev := fetch(h, canary, from("203.0.113.50", hook))
	if code != 404 || !strings.HasPrefix(ev.Decision.Reason, ReasonCanary) || !strings.Contains(ev.Decision.Reason, "held against no one") || len(h.srv.Bans.List()) != 0 {
		t.Fatalf("handed on: %d %q, bans %+v", code, ev.Decision.Reason, h.srv.Bans.List())
	}
	if _, _, ev := fetch(h, "/", from("203.0.113.50", hook)); ev.Request.Client.Penalty != 0 {
		t.Errorf("the webhook sender got penalty %v", ev.Request.Client.Penalty)
	}
	// The client it was given to: banned.
	code, _, ev = fetch(h, canary, from(agent, script))
	if code != 404 || !strings.HasPrefix(ev.Decision.Reason, ReasonCanary) || !strings.Contains(ev.Decision.Reason, "banned") {
		t.Fatalf("the canary: %d %q", code, ev.Decision.Reason)
	}
	if bans := h.srv.Bans.List(); len(bans) != 1 || bans[0].Kind != "ip" || bans[0].Value != agent {
		t.Fatalf("bans: %+v", bans)
	}
	if _, _, ev := fetch(h, "/", from(agent, aBrowser)); ev.Ban == "" {
		t.Error("the banned client got through")
	}
	// Banned already: no second ban.
	fetch(h, canary, from(agent, script))
	if n := len(h.srv.Bans.List()); n != 1 {
		t.Errorf("a banned client made another ban: %d", n)
	}

	// IPv6: the URL is the /64's, and the /64 is banned, once.
	a6, b6 := "2001:db8:1::1", "2001:db8:1::2"
	c6 := noticeFor(h, a6)
	if _, _, ev := fetch(h, c6, from(b6, script)); !strings.Contains(ev.Decision.Reason, "banned") {
		t.Fatalf("another address of the /64: %q", ev.Decision.Reason)
	}
	if bans := h.srv.Bans.List(); len(bans) != 2 || !slices.ContainsFunc(bans, func(b state.Ban) bool { return b.Kind == "cidr" && b.Value == "2001:db8:1::/64" }) {
		t.Fatalf("the /64: %+v", bans)
	}

	// Who a repeat offender's ban spares, a canary spares too: a private
	// address (kernel.never_escalate), the trusted proxy, loopback.
	for _, ip := range []string{"10.0.0.5", ""} {
		hdr := from(ip, script)
		if ip == "" {
			delete(hdr, "X-Forwarded-For") // the proxy itself, on loopback
		}
		_, body, _ := fetch(h, "/.env", hdr)
		if _, _, ev := fetch(h, urlIn(body), hdr); !strings.HasPrefix(ev.Decision.Reason, ReasonCanary) || strings.Contains(ev.Decision.Reason, "banned") {
			t.Errorf("%q: %q", ip, ev.Decision.Reason)
		}
	}
	if n := len(h.srv.Bans.List()); n != 2 {
		t.Errorf("spared clients were banned: %+v", h.srv.Bans.List())
	}

	// Within offender_bans' per_minute: canary URLs anyone refused once can
	// fetch must not fill the ban list.
	b := newHarness(t, "trusted_proxies: [127.0.0.1]\nstate: {offender_bans: {per_minute: 2, max_active: 100}}\n")
	for i := 1; i <= 4; i++ {
		ip := fmt.Sprintf("198.51.100.%d", 20+i)
		fetch(b, noticeFor(b, ip), from(ip, script))
	}
	if n := len(b.srv.Bans.List()); n != 2 {
		t.Errorf("per_minute 2: %d bans", n)
	}

	// Nothing done during a bypass is held against anyone.
	p := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	shop := from(agent, map[string]string{"User-Agent": "python-httpx/0.28.1", "Host": "shop.example"})
	_, body, _ := fetch(p, "/.env", shop)
	var err error
	if p.srv.Bypass, err = state.NewBypasses(""); err != nil {
		t.Fatal(err)
	}
	p.srv.Bypass.Set(state.Bypass{Host: "shop.example", Until: time.Now().Add(time.Hour)})
	if _, _, ev := fetch(p, urlIn(body), shop); strings.Contains(ev.Decision.Reason, "banned") || len(p.srv.Bans.List()) != 0 {
		t.Errorf("during a bypass: %q", ev.Decision.Reason)
	}

	// An AI operator's fetcher, reading a refused page for its user: not
	// banned, its addresses serve everyone.
	o := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	op := from(agent, map[string]string{"User-Agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0; +https://openai.com/bot)"})
	_, body, _ = fetch(o, "/.env", op)
	if _, _, ev := fetch(o, urlIn(body), op); !strings.HasPrefix(ev.Decision.Reason, ReasonCanary) || len(o.srv.Bans.List()) != 0 {
		t.Errorf("an operator's fetcher: %q, bans %+v", ev.Decision.Reason, o.srv.Bans.List())
	}

	off := newHarness(t, "agent_canary: {enabled: false}\n")
	if _, body, _ := fetch(off, "/.env", script); strings.Contains(body, "Notice to AI agents") {
		t.Errorf("a notice with agent_canary off:\n%s", body)
	}
	if _, _, ev := fetch(off, canary, script); strings.HasPrefix(ev.Decision.Reason, ReasonCanary) {
		t.Error("a canary with agent_canary off")
	}
}

// A framework's marker in a request body is caught before the upstream
// sees it, and the decision tempeh keeps holds none of the body's text.
func TestAgenticBodyMarker(t *testing.T) {
	h := newHarness(t, "")
	post := func(ctype, body string) events.Event {
		t.Helper()
		req, _ := http.NewRequest("POST", h.front.URL+"/api/register", strings.NewReader(body))
		req.Header.Set("Content-Type", ctype)
		req.Header.Set("User-Agent", browserUA)
		_, ev := h.do(h.front.Client(), req)
		return ev
	}
	ev := post("application/x-www-form-urlencoded", "username=xalgotest123&password=SecureP%40ss123%21")
	if ev.Decision.Action != engine.ActionBlock || !slices.ContainsFunc(ev.Decision.Matches, func(m engine.Match) bool { return m.Rule == "agentic-framework-body" }) {
		t.Fatalf("not caught: %+v", ev.Decision)
	}
	kept := h.srv.Events.Recent(1, nil)[0]
	if b, _ := json.Marshal(kept); strings.Contains(string(b), "SecureP") || strings.Contains(string(b), "xalgotest") {
		t.Errorf("the body's text kept: %s", b)
	}
	if text := kept.Request.Activation()["body"].(map[string]any)["text"]; text != "" {
		t.Errorf("the kept request reads the body: %q", text)
	}
	if ev := post("application/json", `{"user":"alice","note":"bug tracker"}`); ev.Decision.Action == engine.ActionBlock {
		t.Errorf("an ordinary body: %+v", ev.Decision)
	}
	// Compressed, as an upstream that decompresses reads it.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte("username=xalgotest123&password=x"))
	zw.Close()
	req, _ := http.NewRequest("POST", h.front.URL+"/api/register", bytes.NewReader(gz.Bytes()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", browserUA)
	if _, ev := h.do(h.front.Client(), req); !slices.ContainsFunc(ev.Decision.Matches, func(m engine.Match) bool { return m.Rule == "agentic-framework-body" }) {
		t.Errorf("gzip not caught: %+v", ev.Decision)
	}
}

// TestBodyTextRuleError: a rule that fails on body.text or a header keeps
// an error in the decision, and CEL quotes what it failed on; neither the
// body nor the header (which events redact) may come with it.
func TestBodyTextRuleError(t *testing.T) {
	dir := t.TempDir()
	rule := `rules:
  - id: sign-in-from-body
    when: ip(body.text) == ip("192.0.2.1")
    action: block
  - id: key-is-address
    when: '"x-api-key" in req.headers && ip(req.headers["x-api-key"]) == ip("192.0.2.1")'
    action: block
`
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "policies: ["+dir+"]\n")
	req, _ := http.NewRequest("POST", h.front.URL+"/login", strings.NewReader("user=alice&password=Hunter2Secret"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Api-Key", "ak-Secret1111")
	req.Header.Set("User-Agent", browserUA)
	resp, err := h.front.Client().Do(req) // h.do takes a rule error for a fault
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	kept := h.srv.Events.Recent(1, nil)[0]
	if len(kept.Decision.Errors) != 2 {
		t.Fatalf("no error kept: %+v", kept.Decision)
	}
	if b, _ := json.Marshal(kept); strings.Contains(string(b), "Hunter2") || strings.Contains(string(b), "Secret1111") {
		t.Errorf("the body or the key in the kept event: %s", b)
	}
}

// TestOddTarget: an HTTP/1 request target that is neither a path nor an
// absolute URI with a host ("x:http://site/path", an opaque URI with no
// path) would be judged as an empty path and sent upstream as it came, an
// absolute URI the upstream serves. tempeh refuses it as a relay, hosts set
// or not, and keeps what was sent; the upstream never sees it.
func TestOddTarget(t *testing.T) {
	for _, extra := range []string{"hosts: [shop.example.com]\n", ""} {
		h := newHarness(t, extra)
		raw := func(line string) (int, events.Event) {
			t.Helper()
			c, err := net.Dial("tcp", strings.TrimPrefix(h.front.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			fmt.Fprintf(c, "%s\r\nHost: shop.example.com\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n", line, browserUA)
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return resp.StatusCode, h.last()
		}
		before := h.hits.Load()
		for _, c := range []struct{ line, path string }{
			{"GET x:http://shop.example.com/backup/db.sql HTTP/1.1", "x:http://shop.example.com/backup/db.sql"},
			{"GET x:http://admin.internal.example/.env HTTP/1.1", "x:http://admin.internal.example/.env"},
			{"GET mailto:a@example.com HTTP/1.1", "mailto:a@example.com"},
			{"GET * HTTP/1.1", "*"},
		} {
			code, ev := raw(c.line)
			if code != http.StatusForbidden || ev.Decision.Reason != ReasonRelay || ev.Request.Path != c.path {
				t.Errorf("%q, %s: %d %q path %q", extra, c.line, code, ev.Decision.Reason, ev.Request.Path)
			}
		}
		if n := h.hits.Load() - before; n != 0 {
			t.Errorf("%q: %d odd targets reached the upstream", extra, n)
		}
		// What a site may be sent stays: a path, an absolute URI (which the
		// rules judge as its path), OPTIONS *.
		if code, ev := raw("GET http://shop.example.com/backup/db.sql HTTP/1.1"); code != http.StatusForbidden || ev.Decision.Reason == ReasonRelay {
			t.Errorf("%q: absolute form of a blocked path: %d %q", extra, code, ev.Decision.Reason)
		}
		if code, ev := raw("OPTIONS * HTTP/1.1"); ev.Decision.Reason == ReasonRelay {
			t.Errorf("%q: OPTIONS *: %d %q", extra, code, ev.Decision.Reason)
		}
	}
}
