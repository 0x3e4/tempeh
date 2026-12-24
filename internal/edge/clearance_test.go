package edge

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/state"
)

// What tempeh reads of real browsers: Chrome's first connection, the next
// one with its TLS session resumed, its WebSocket, and HTTP/3.
const (
	ja4Chrome  = "t13d1517h2_8daaf6152771_cb7bf5808d99"
	ja4Resumed = "t13d1518h2_8daaf6152771_e2d80978ab2e"
	ja4Socket  = "t13d1517h1_8daaf6152771_c4a234726a38"
	ja4H3      = "q13d0312h3_55b375c5d22e_178839b6cec1"
	ja4H3Again = "q13d0313h3_55b375c5d22e_b0954bf1abdf"
	ja4Curl    = "t13d2011h2_2b729b4bf6f3_36bf25f296df"
	// Scripts that offer the same cipher suites as Chrome: Go's QUIC (there
	// are only three to offer), and Go's TLS told to.
	ja4GoH3   = "q13i0312h3_55b375c5d22e_4156cdf64688"
	ja4GoLike = "t13d1511h2_8daaf6152771_9d2f1a7a3a1c"
)

// raws are the raw forms of these hellos, as far as they tell a client.
var raws = map[string]string{
	ja4Chrome:  "t13d1517h2_002f_0005,000d,001b,0023,44cd,fe0d_" + chromeSigs,
	ja4Resumed: "t13d1518h2_002f_0005,000d,001b,0023,0029,44cd,fe0d_" + chromeSigs,
	ja4Socket:  "t13d1517h1_002f_0005,000d,001b,0023,0029,fe0d_" + chromeSigs,
	ja4H3:      "q13d0312h3_1301_000d,001b,0039,44cd,fe0d_" + chromeH3Sigs,
	ja4H3Again: "q13d0313h3_1301_000d,001b,0029,0039,44cd,fe0d_" + chromeH3Sigs,
	ja4GoH3:    "q13i0312h3_1301_0005,000d,0039,ff01_" + goSigs,
	ja4GoLike:  "t13d1511h2_002f_0005,000d,0012,0017,ff01_" + goSigs,
}

const (
	chromeSigs   = "0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601"
	chromeH3Sigs = "0403,0804,0401,0503,0805,0501,0806,0601,0201"
	goSigs       = "0804,0403,0807,0805,0806,0401,0501,0601,0503,0603"
)

// from is a request of one browser as it comes over one connection.
func from(ip, ja4 string) *engine.Request {
	return &engine.Request{ClientIP: ip, Host: "shop.example.com", Headers: map[string]string{"user-agent": browserUA},
		TLS: engine.TLSInfo{Present: ja4 != "", JA4: ja4, JA4R: raws[ja4], GREASE: strings.Contains(raws[ja4], chromeSigs)}}
}

// jar is a request that carries the cookies set on an answer.
func jar(resp *httptest.ResponseRecorder) *http.Request {
	r := httptest.NewRequest("GET", "https://shop.example.com/", nil)
	if resp != nil {
		for _, c := range resp.Result().Cookies() {
			r.AddCookie(c)
		}
	}
	return r
}

// clear solves a challenge as req, sending what r carries.
func (h *harness) clear(r *http.Request, req *engine.Request, now time.Time) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.srv.setClearance(w, r, &reqCtx{req: req}, now)
	return w
}

// A clearance lasts over the browser's next connections, whose JA4 is
// another: TLS sessions are resumed, a WebSocket offers HTTP/1.1. Another
// TLS stack, network, browser or host has no use for it.
func TestClearanceNextConnection(t *testing.T) {
	h := challengeHarness(t)
	r := jar(h.clear(jar(nil), from("203.0.113.7", ja4Chrome), time.Now()))
	for name, c := range map[string]struct {
		ip, ja4 string
		want    bool
	}{
		"the same connection":       {"203.0.113.7", ja4Chrome, true},
		"resumed":                   {"203.0.113.7", ja4Resumed, true},
		"a WebSocket":               {"203.0.113.7", ja4Socket, true},
		"a neighbour in the /24":    {"203.0.113.99", ja4Chrome, true},
		"another network":           {"198.51.100.7", ja4Chrome, false},
		"another TLS stack":         {"203.0.113.7", ja4Curl, false},
		"one with Chrome's ciphers": {"203.0.113.7", ja4GoLike, false},
		"without TLS":               {"203.0.113.7", "", false},
		"HTTP/3, not earned there":  {"203.0.113.7", ja4H3, false},
	} {
		if got := h.srv.cleared(r, from(c.ip, c.ja4)); got != c.want {
			t.Errorf("%s: cleared %v, want %v", name, got, c.want)
		}
	}
	other := from("203.0.113.7", ja4Chrome)
	other.Headers["user-agent"] = "curl/8"
	if h.srv.cleared(r, other) {
		t.Error("another User-Agent is cleared")
	}
	other = from("203.0.113.7", ja4Chrome)
	other.Host = "blog.example.com"
	if h.srv.cleared(r, other) {
		t.Error("another host is cleared")
	}
}

// A browser that takes up HTTP/3 solves one challenge there and keeps the
// clearance it has over HTTP/2: it may go back and forth. Each lasts as long
// as it was given for.
func TestClearancePerTransport(t *testing.T) {
	h := challengeHarness(t)
	const ip = "203.0.113.7"
	now := time.Now()
	ttl := h.srv.limits.Load().challenge.ttl
	tcp := jar(h.clear(jar(nil), from(ip, ja4Chrome), now.Add(time.Minute-ttl))) // a minute left
	if !h.srv.clearedElsewhere(tcp, from(ip, ja4H3), now) || h.srv.clearedElsewhere(tcp, from(ip, ja4Chrome), now) {
		t.Error("a clearance of the other transport is not told apart")
	}
	both := jar(h.clear(tcp, from(ip, ja4H3), now))
	for _, ja4 := range []string{ja4Chrome, ja4Resumed, ja4H3, ja4H3Again} {
		if !h.srv.cleared(both, from(ip, ja4)) {
			t.Errorf("%s is not cleared by a clearance for both", ja4)
		}
	}
	// A script's TLS stack is cleared over neither.
	for _, ja4 := range []string{ja4Curl, ja4GoLike, ja4GoH3} {
		if h.srv.cleared(both, from(ip, ja4)) {
			t.Errorf("%s is cleared", ja4)
		}
	}
	// HTTP/2's ran out: HTTP/3's stays, and solving there again does not
	// bring the other back.
	es := h.srv.clearances(both, now.Add(2*time.Minute))
	if len(es) != 1 || es[0].transport() != 1 {
		t.Fatalf("two minutes on: %d entries", len(es))
	}
	late := jar(h.clear(both, from(ip, ja4H3), now.Add(2*time.Minute)))
	if es := h.srv.clearances(late, now.Add(2*time.Minute)); len(es) != 1 {
		t.Errorf("a clearance that ran out was sealed again: %d entries", len(es))
	}
	// A cookie that was changed is nobody's, and nothing of it is sealed again.
	broken := httptest.NewRequest("GET", "https://shop.example.com/", nil)
	c := both.Cookies()[0]
	v := []byte(c.Value)
	v[10] ^= 1
	broken.AddCookie(&http.Cookie{Name: c.Name, Value: string(v)})
	if es := h.srv.clearances(jar(h.clear(broken, from(ip, ja4H3), now)), now); len(es) != 1 {
		t.Errorf("a forged entry was sealed: %d entries", len(es))
	}
	// Two entries at most, whatever was solved in which order.
	r := both
	for _, ja4 := range []string{ja4Chrome, ja4H3, ja4Curl, ja4GoH3, ja4Chrome} {
		r = jar(h.clear(r, from(ip, ja4), now))
	}
	if es := h.srv.clearances(r, now); len(es) != 2 || !h.srv.cleared(r, from(ip, ja4Chrome)) || h.srv.cleared(r, from(ip, ja4H3)) {
		t.Errorf("after five: %d entries", len(es))
	}
}

// The page came over HTTP/2 and its answer over HTTP/3: no clearance, but no
// block (and its penalty) either; the page gets a new challenge. Over the
// same transport, another stack's answer is refused as ever.
func TestAnswerOverAnotherTransport(t *testing.T) {
	h := challengeHarness(t)
	const ip = "203.0.113.7"
	now := time.Now()
	token := h.srv.newChallenge(from(ip, ja4Chrome), 8, false, now)
	wait := h.srv.newWait(from(ip, ja4Chrome), 0, now)
	for name, c := range map[string]struct{ ip, ja4, want string }{
		"the next connection": {ip, ja4Resumed, ""},
		"HTTP/3 since":        {ip, ja4H3, otherTransport},
		"another stack":       {ip, ja4Curl, "issued to another client"},
		"another network":     {"198.51.100.7", ja4Chrome, "issued to another client"},
	} {
		req := from(c.ip, c.ja4)
		if why := h.srv.solved(req, token, proof(token, 8, true), now); why != c.want {
			t.Errorf("%s: %q, want %q", name, why, c.want)
		}
		if why := h.srv.waited(req, wait, now); why != c.want {
			t.Errorf("%s, the wait: %q, want %q", name, why, c.want)
		}
	}
	answer := func(r *http.Request) (int, engine.Decision) {
		w, rc := httptest.NewRecorder(), &reqCtx{req: from(ip, ja4H3)}
		h.srv.answerChallenge(w, r, rc)
		if len(w.Result().Cookies()) != 0 {
			t.Error("a clearance was given")
		}
		return w.Code, rc.decision
	}
	r := httptest.NewRequest("POST", ChallengePath, strings.NewReader("token="+token+"&nonce="+proof(token, 8, true)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if code, d := answer(r); code != http.StatusConflict || d.Action != engine.ActionChallenge {
		t.Errorf("the proof of work: %d %s %q", code, d.Action, d.Reason)
	}
	if code, d := answer(httptest.NewRequest("GET", ChallengePath+"?wait="+wait+"&to=/guarded", nil)); code != http.StatusSeeOther || d.Action != engine.ActionChallenge {
		t.Errorf("the wait: %d %s %q", code, d.Action, d.Reason)
	}
}

// A page open during the update holds a token of the old form: ours, and
// worth a new challenge, no block.
func TestAnswerFromBeforeTheUpdate(t *testing.T) {
	h := challengeHarness(t)
	req, now := from("203.0.113.7", ja4Chrome), time.Now()
	if why := h.srv.solved(req, h.srv.seal("challenge", make([]byte, challengeSize-1)), "1", now); why != "expired" {
		t.Errorf("a challenge: %q", why)
	}
	if why := h.srv.waited(req, h.srv.seal("wait", make([]byte, waitSize-1)), now); why != "expired" {
		t.Errorf("a wait: %q", why)
	}
	if why := h.srv.solved(req, h.srv.seal("wait", make([]byte, challengeSize-1)), "1", now); why == "expired" || why == "" {
		t.Errorf("another token of that size: %q", why)
	}
}

// Whoever asks for a WebSocket is excused from checks a page load has to
// pass, so a page is no answer to it. Others get theirs.
func TestWebSocketGetsNoPage(t *testing.T) {
	h := newHarness(t, "")
	handshake := map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
		"Sec-WebSocket-Version": "13", "Origin": "https://shop.example.com", "Accept-Language": "en"}
	for _, c := range []struct {
		name, ua, drop string
		status         int
	}{
		{"as a browser", browserUA, "", http.StatusBadGateway},
		{"a page load", browserUA, "Upgrade", http.StatusOK},
		{"a tool that says so", "curl/8.17.0", "", http.StatusOK},
	} {
		hdr := maps.Clone(handshake)
		hdr["User-Agent"] = c.ua
		delete(hdr, c.drop)
		resp, ev := h.get("/", hdr)
		if held := findMatch(ev, "websocket-not-switched") != nil; resp.StatusCode != c.status || held != (c.status != http.StatusOK) {
			t.Errorf("%s: %d, withheld %v", c.name, resp.StatusCode, held)
		}
		if ev.Request.Client.Penalty != 0 {
			t.Errorf("%s: a penalty of %.0f", c.name, ev.Request.Client.Penalty)
		}
	}
}

// Solved over HTTP/2 a moment ago, asked again over HTTP/3: the page solves
// another, where it would say that cookies are blocked (data-again).
func TestChallengePageAgain(t *testing.T) {
	h := challengeHarness(t)
	const ip = "203.0.113.7"
	solved := jar(h.clear(jar(nil), from(ip, ja4Chrome), time.Now()))
	for name, c := range map[string]struct {
		r    *http.Request
		ja4  string
		want bool
	}{
		"nothing solved":        {jar(nil), ja4H3, false},
		"solved over HTTP/2":    {solved, ja4H3, true},
		"it does not come back": {solved, ja4Curl, false},
	} {
		c.r.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()
		h.srv.challenge(w, c.r, from(ip, c.ja4), 8, false)
		if got := strings.Contains(w.Body.String(), `data-again="1"`); got != c.want {
			t.Errorf("%s: data-again %v, want %v", name, got, c.want)
		}
	}
}

// The visitor cookie tells who comes back over each transport, too.
func TestReturningPerTransport(t *testing.T) {
	h := newHarness(t, "")
	const ip = "203.0.113.7"
	now := time.Now()
	name := h.srv.limits.Load().visitorName
	visit := func(ja4 string, at time.Time, cookie string) (bool, string) {
		r := httptest.NewRequest("GET", "https://shop.example.com/", nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: name, Value: cookie})
		}
		req := from(ip, ja4)
		back, before := h.srv.returning(r, req, at)
		return back, h.srv.visitorToken(req, at, before)
	}
	back, c1 := visit(ja4Chrome, now, "")
	if back {
		t.Fatal("back without a cookie")
	}
	if back, _ := visit(ja4Resumed, now, c1); !back {
		t.Error("the next connection is a stranger's")
	}
	if back, _ := visit(ja4Curl, now, c1); back {
		t.Error("another TLS stack comes back")
	}
	back, c2 := visit(ja4H3, now, c1)
	if back {
		t.Error("the first time over HTTP/3 is no coming back")
	}
	for _, ja4 := range []string{ja4Chrome, ja4H3Again} {
		if back, _ := visit(ja4, now.Add(time.Hour), c2); !back {
			t.Errorf("%s is a stranger's after both", ja4)
		}
	}
	age := h.srv.limits.Load().visitor
	if back, _ := visit(ja4Chrome, now.Add(age+time.Hour), c2); back {
		t.Error("back after the cookie's lifetime")
	}
	if back, _ := visit(ja4Chrome, now.Add(-time.Hour), c2); back {
		t.Error("a cookie from the future counts")
	}
}

// Everyone being challenged for a while stops people, too: their swarm (one
// browser version, say) must not look like one the rules refuse.
func TestForEveryoneIsNoRefusal(t *testing.T) {
	h := guardedHarness(t, "challenge: {difficulty: 8}\ntrusted_proxies: [127.0.0.1]\n")
	host := strings.Split(strings.TrimPrefix(h.front.URL, "http://"), ":")[0]
	blocked := func(path string) float64 {
		var last engine.SwarmInfo
		for i := range 12 {
			_, ev := h.get(path, map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "X-Forwarded-For": "198.51.100." + string(rune('1'+i%9))})
			if ev.Decision.Action != engine.ActionChallenge {
				t.Fatalf("%s: %s %s", path, ev.Decision.Action, ev.Decision.Reason)
			}
			last = ev.Request.Swarm
		}
		return last.Blocked
	}
	h.srv.Bypass.Set(state.Bypass{Host: host, Mode: state.ModeAttack, Until: time.Now().Add(time.Hour)})
	if got := blocked("/"); got != 0 {
		t.Errorf("everyone challenged: swarm.blocked %.2f, want 0", got)
	}
	h.srv.Bypass.Remove(host)
	if got := blocked("/guarded"); got == 0 {
		t.Error("challenged by a rule: swarm.blocked 0")
	}
}
