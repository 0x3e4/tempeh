package login

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

const sid = "0123456789abcdef0123" // a session id: long enough

var (
	chrome   = Device{UA: "Mozilla/5.0 Chrome/141.0", JA4: "t13d1516h2_8daaf6152771_d8a2da3f94cd"}
	chromeH3 = Device{UA: "Mozilla/5.0 Chrome/141.0", JA4: "q13d0311h3_55b375c5d22e_c183556c78e2"}
	script   = Device{UA: "python-requests/2.32.3", JA4: "t13d3112h1_e8f1e7e78f70_6bebaf5329ac"}
)

func sessionTracker(t *testing.T) (*Tracker, *Endpoint) {
	t.Helper()
	tr, e := tracker(10 * time.Minute)
	tr.WithLong(24*time.Hour).WithSessions(24*time.Hour, []SessionPath{{Path: "/oauth2/callback", Method: "GET"}})
	return tr, e
}

func TestSessionFound(t *testing.T) {
	tr, _ := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	started := tr.StartSessions([]string{"sid=" + sid + "; Path=/; HttpOnly", "lang=en; Path=/"}, tr.Account("alice"), "c1", "post", chrome, ViaLogin, now)
	if len(started) != 1 || !strings.HasPrefix(started[0], "sid=") {
		t.Fatalf("started %v: a setting is no session", started)
	}
	// The pages after the login: another swarm (a GET sends other headers
	// than the login's POST), the same device.
	got := tr.Session("lang=en; sid="+sid, "c1", "get", chrome, now.Add(5*time.Second))
	if got.ID == "" || "sid="+got.ID != started[0] || got.Via != ViaLogin || got.Age != 5 ||
		got.DeviceChanged || got.ClientChanged || got.ClientAccounts != 1 || got.SwarmAccounts != 1 {
		t.Fatalf("the login's own: %+v", got)
	}
	// The same cookie in a script, from another network.
	if got := tr.Session("sid="+sid, "c2", "s2", script, now.Add(time.Minute)); !got.DeviceChanged || !got.ClientChanged {
		t.Fatalf("moved: %+v", got)
	}
	for name, cookies := range map[string]string{
		"another value":        "sid=" + sid + "x",
		"the value elsewhere":  "other=" + sid,
		"none":                 "",
		"a broken header":      ";;=;sid",
		"the name in a value":  "x=sid=" + sid,
		"the value cut short":  "sid=" + sid[:15],
		"a name with a space":  "sid =" + sid,
		"the name, other case": "SID=" + sid,
	} {
		if got := tr.Session(cookies, "c1", "s1", chrome, now); got.ID != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := tr.Session("sid="+sid, "c1", "s1", chrome, now.Add(24*time.Hour)); got.ID != "" {
		t.Errorf("a day on, the session is over: %+v", got)
	}
}

// The device is the same browser across HTTP/3, whose TLS fingerprint is
// another, and without a TLS fingerprint at all; a new User-Agent or
// another fingerprint over the same transport is another device.
func TestSessionDevice(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for name, c := range map[string]struct {
		uses    []Device
		changed bool
	}{
		"over HTTP/3 after the login": {[]Device{chromeH3, chrome, chromeH3}, false},
		"behind a proxy without TLS":  {[]Device{{UA: chrome.UA}}, false},
		"no User-Agent":               {[]Device{{JA4: chrome.JA4}}, false},
		"a script":                    {[]Device{script}, true},
		"the User-Agent copied":       {[]Device{{UA: chrome.UA, JA4: script.JA4}}, true},
		"another browser over HTTP/3": {[]Device{chromeH3, {UA: chrome.UA, JA4: "q13d0310h3_aaaaaaaaaaaa_bbbbbbbbbbbb"}}, true},
		"a script copying everything": {[]Device{chrome}, false}, // the limit: it looks the same
	} {
		tr, _ := sessionTracker(t)
		tr.StartSessions([]string{"sid=" + sid}, "a", "c1", "s1", chrome, ViaLogin, now)
		var got engine.SessionInfo
		for _, d := range c.uses {
			got = tr.Session("sid="+sid, "c1", "s1", d, now)
		}
		if got.DeviceChanged != c.changed {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A session that started without knowing the device learns it.
	tr, _ := sessionTracker(t)
	tr.StartSessions([]string{"sid=" + sid}, "a", "c1", "s1", Device{}, ViaLogin, now)
	tr.Session("sid="+sid, "c1", "s1", chrome, now)
	if got := tr.Session("sid="+sid, "c1", "s1", script, now); !got.DeviceChanged {
		t.Errorf("learnt: %+v", got)
	}
	// What another device showed is not taken for the session's.
	tr, _ = sessionTracker(t)
	tr.StartSessions([]string{"sid=" + sid}, "a", "c1", "s1", Device{UA: chrome.UA}, ViaLogin, now)
	tr.Session("sid="+sid, "c2", "s2", script, now)
	if got := tr.Session("sid="+sid, "c1", "s1", chrome, now); got.DeviceChanged {
		t.Errorf("the script's fingerprint was kept: %+v", got)
	}
}

// What two clients or two accounts got the same value of is no session: a
// consent cookie, a "remember me" on two devices.
func TestSessionShared(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for name, second := range map[string][2]string{
		"another client":  {"alice", "c2"},
		"another account": {"bob", "c1"},
	} {
		tr, _ := sessionTracker(t)
		tr.StartSessions([]string{"remember=" + sid}, tr.Account("alice"), "c1", "s1", chrome, ViaLogin, now)
		tr.StartSessions([]string{"remember=" + sid}, tr.Account(second[0]), second[1], "s1", chrome, ViaLogin, now.Add(time.Minute))
		tr.StartSessions([]string{"remember=" + sid}, tr.Account("alice"), "c1", "s1", chrome, ViaLogin, now.Add(2*time.Minute))
		if got := tr.Session("remember="+sid, "c1", "s1", chrome, now.Add(3*time.Minute)); got.ID != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// The same login again is the same session.
	tr, _ := sessionTracker(t)
	tr.StartSessions([]string{"sid=" + sid}, tr.Account("alice"), "c1", "s1", chrome, ViaLogin, now)
	tr.StartSessions([]string{"sid=" + sid}, tr.Account("alice"), "c1", "s1", chrome, ViaLogin, now.Add(time.Minute))
	if got := tr.Session("sid="+sid, "c1", "s1", chrome, now.Add(2*time.Minute)); got.ID == "" || got.Age != 60 {
		t.Errorf("logged in again: %+v", got)
	}
}

func TestSessionNotStarted(t *testing.T) {
	tr, _ := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	for _, sc := range []string{
		"sid=short",
		"sid=" + sid + "; Max-Age=0",
		"sid=" + sid + "; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
		"sid=",
		"not a cookie",
		strings.Repeat("n", 65) + "=" + sid,
	} {
		if got := tr.StartSessions([]string{sc}, "a", "c", "s", chrome, ViaLogin, now); len(got) != 0 {
			t.Errorf("%q started %v", sc, got)
		}
	}
	many := make([]string, 10)
	for i := range many {
		many[i] = fmt.Sprintf("c%d=%s", i, sid)
	}
	if got := tr.StartSessions(many, "a", "c", "s", chrome, ViaLogin, now); len(got) != maxStarted {
		t.Errorf("one answer started %d sessions", len(got))
	}
}

// A session follows its cookie when the answer sets it anew, and ends
// when the answer deletes it.
func TestSessionRotates(t *testing.T) {
	tr, _ := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	tr.StartSessions([]string{"sid=" + sid}, tr.Account("alice"), "c1", "s1", chrome, ViaLogin, now)
	first := tr.Session("sid="+sid, "c1", "s1", chrome, now.Add(time.Second))
	next := sid + "-next"
	moved, ended := tr.RotateSession(first.ID, []string{"lang=en", "sid=" + next + "; Path=/"}, now.Add(time.Second))
	if len(moved) != 1 || ended {
		t.Fatalf("moved %v", moved)
	}
	got := tr.Session("sid="+next, "c2", "s1", script, now.Add(10*time.Second))
	if got.ID != moved[0] || got.Age != 10 || !got.ClientChanged || !got.DeviceChanged {
		t.Fatalf("the new cookie is the login's session: %+v", got)
	}
	// The old cookie still counts for requests sent before the answer, not
	// after a minute.
	if got := tr.Session("sid="+sid, "c1", "s1", chrome, now.Add(30*time.Second)); got.ID != first.ID {
		t.Fatalf("the old cookie at once: %+v", got)
	}
	if got := tr.Session("sid="+sid, "c1", "s1", chrome, now.Add(2*time.Minute)); got.ID != "" {
		t.Fatalf("the old cookie later: %+v", got)
	}
	// Another path's cookie of the same name is not the session's.
	if out, ended := tr.RotateSession(got.ID, []string{"sid=; Path=/legacy; Max-Age=0"}, now.Add(time.Minute)); out != nil || ended {
		t.Fatalf("a cookie elsewhere ended it: %v %v", out, ended)
	}
	// Deleted and set in one answer: moved.
	again := sid + "-again"
	if out, ended := tr.RotateSession(got.ID, []string{"sid=; Path=/; Max-Age=0", "sid=" + again + "; Path=/"}, now.Add(time.Minute)); len(out) != 1 || ended {
		t.Fatalf("deleted and set: %v %v", out, ended)
	}
	cur := tr.Session("sid="+again, "c1", "s1", chrome, now.Add(time.Minute))
	if out, ended := tr.RotateSession(cur.ID, []string{"sid=; Path=/; Max-Age=0"}, now.Add(time.Minute)); len(out) != 0 || !ended {
		t.Fatalf("logged out: %v %v", out, ended)
	}
	if got := tr.Session("sid="+again, "c1", "s1", chrome, now.Add(2*time.Minute)); got.ID != "" {
		t.Fatalf("after the logout: %+v", got)
	}
	if out, ended := tr.RotateSession("", []string{"sid=" + next}, now); out != nil || ended {
		t.Fatalf("no session moved %v", out)
	}
}

// A session without an account, its cookie set anew on every answer, is
// one session in the counts, not one for each cookie.
func TestSessionRotatesCountsOnce(t *testing.T) {
	tr, _ := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	started := tr.StartSessions([]string{"app=" + sid + "0"}, "", "c1", "s1", chrome, ViaCallback, now)
	id := strings.TrimPrefix(started[0], "app=")
	var got engine.SessionInfo
	for i := range 8 {
		got = tr.Session(fmt.Sprintf("app=%s%d", sid, i), "c1", "s1", chrome, now)
		if got.ID != id {
			t.Fatalf("rotation %d: %+v", i, got)
		}
		moved, _ := tr.RotateSession(id, []string{fmt.Sprintf("app=%s%d", sid, i+1)}, now)
		id = moved[0]
	}
	if got.ClientAccounts != 1 || got.SwarmAccounts != 1 {
		t.Fatalf("%+v", got)
	}
}

// TLS session resumption adds pre_shared_key, a WebSocket offers another
// ALPN: the same browser all the same.
func TestSessionDeviceResumed(t *testing.T) {
	tr, _ := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	tr.StartSessions([]string{"sid=" + sid}, "a", "c1", "s1", chrome, ViaLogin, now)
	for _, ja4 := range []string{
		"t13d1517h2_8daaf6152771_b0da82dd1658", // resumed
		"t13d1516h1_8daaf6152771_e5627efa2ab1", // a WebSocket, HTTP/1.1
		"t13i1516h2_8daaf6152771_d8a2da3f94cd", // no SNI
	} {
		if got := tr.Session("sid="+sid, "c1", "s1", Device{UA: chrome.UA, JA4: ja4}, now); got.DeviceChanged {
			t.Errorf("%s: %+v", ja4, got)
		}
	}
	if got := tr.Session("sid="+sid, "c1", "s1", Device{UA: chrome.UA, JA4: "t13d1516h2_aaaaaaaaaaaa_d8a2da3f94cd"}, now); !got.DeviceChanged {
		t.Errorf("other ciphers: %+v", got)
	}
	if k, _ := deviceJA4("odd"); k != "odd" {
		t.Errorf("a JA4 of another form: %q", k)
	}
}

// A cookie every client of a load balancer gets, set on a login's answer,
// is no session once more browsers or addresses carry it than a session's
// owner and a thief.
func TestSessionCarriedByMany(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tr, _ := sessionTracker(t)
	tr.StartSessions([]string{"BIGipServerpool=1677787402.20480.0000"}, "a", "c1", "s1", chrome, ViaLogin, now)
	for i, ua := range []string{"Firefox/140", "Safari/18", "Edge/141"} {
		got := tr.Session("BIGipServerpool=1677787402.20480.0000", fmt.Sprintf("v%d", i), "s", Device{UA: ua}, now)
		if i < 2 && got.ID == "" || i == 2 && got.ID != "" {
			t.Fatalf("browser %d: %+v", i, got)
		}
	}
	tr.StartSessions([]string{"BIGipServerpool=1677787402.20480.0000"}, "a", "c1", "s1", chrome, ViaLogin, now.Add(time.Minute))
	if got := tr.Session("BIGipServerpool=1677787402.20480.0000", "c1", "s1", chrome, now.Add(time.Minute)); got.ID != "" {
		t.Fatalf("set again: %+v", got)
	}
	// The same browser everywhere, from many addresses.
	tr, _ = sessionTracker(t)
	tr.StartSessions([]string{"lb=" + sid}, "a", "c1", "s1", chrome, ViaLogin, now)
	for i := range maxSessionClients {
		got := tr.Session("lb="+sid, fmt.Sprintf("v%d", i), "s", chrome, now)
		if i < maxSessionClients-1 && got.ID == "" || i == maxSessionClients-1 && got.ID != "" {
			t.Fatalf("address %d: %+v", i, got)
		}
	}
}

// Of several sessions, the one this client started counts.
func TestSessionOwnFirst(t *testing.T) {
	tr, _ := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	tr.StartSessions([]string{"a=" + sid}, "x", "elsewhere", "s", chrome, ViaLogin, now)
	tr.StartSessions([]string{"b=" + sid}, "y", "c1", "s", chrome, ViaLogin, now)
	if got := tr.Session("a="+sid+"; b="+sid, "c1", "s", chrome, now); got.ID != tr.sessionID("b", sid) || got.ClientChanged {
		t.Fatalf("%+v", got)
	}
}

// A header full of cookies costs at most maxCandidates HMACs.
func TestSessionCandidatesBounded(t *testing.T) {
	tr, _ := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	tr.StartSessions([]string{"sid=" + sid}, "a", "c1", "s1", chrome, ViaLogin, now)
	junk := strings.Repeat("sid=AAAAAAAAAAAAAAAAAAAA; ", maxCandidates)
	if got := tr.Session(junk+"sid="+sid, "c1", "s1", chrome, now); got.ID != "" {
		t.Fatalf("looked past %d cookies: %+v", maxCandidates, got)
	}
	if got := tr.Session(strings.Repeat("sid=AAAAAAAAAAAAAAAAAAAA; ", maxCandidates-1)+"sid="+sid, "c1", "s1", chrome, now); got.ID == "" {
		t.Fatal("within the bound")
	}
}

// A callback's answers start sessions for one address up to a bound per
// window; a full table drops a session without an account first.
func TestSessionCallbacksBounded(t *testing.T) {
	tr, _ := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	n := 0
	for i := range 2 * maxCallbackStarts {
		n += len(tr.StartSessions([]string{fmt.Sprintf("app=%s%d", sid, i)}, "", "c1", "s", chrome, ViaCallback, now))
	}
	if n != maxCallbackStarts {
		t.Fatalf("%d started", n)
	}
	tr, _ = sessionTracker(t)
	tr.StartSessions([]string{"sid=" + sid}, "alice", "c", "s", chrome, ViaLogin, now)
	for i := range maxSessions + 10 {
		tr.StartSessions([]string{fmt.Sprintf("app=%s%d", sid, i)}, "", fmt.Sprintf("c%d", i), "s", chrome, ViaCallback, now)
	}
	if got := tr.Session("sid="+sid, "c", "s", chrome, now); got.ID == "" {
		t.Fatal("the login's session was dropped for callbacks'")
	}
}

// HttpOnly cookies first: a session's is, a CSRF token for scripts is not.
func TestSessionHttpOnlyFirst(t *testing.T) {
	tr, _ := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	var sc []string
	for i := range maxStarted {
		sc = append(sc, fmt.Sprintf("csrf%d=%s", i, sid))
	}
	sc = append(sc, "sid="+sid+"; HttpOnly")
	if got := tr.StartSessions(sc, "a", "c", "s", chrome, ViaLogin, now); len(got) != maxStarted || !strings.HasPrefix(got[0], "sid=") {
		t.Fatalf("%v", got)
	}
}

// A swarm whose logins mostly fail starts sessions, and a harvester uses
// many accounts' of them: stuffing, then harvesting. The harvester's
// requests are a swarm of their own; the failures are the login swarm's.
func TestSessionHarvest(t *testing.T) {
	tr, e := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	for i := range 100 {
		client := fmt.Sprintf("c%d", i)
		l := tr.Attempt(e, client, fmt.Sprintf("a%d", i), "stuffer", now)
		if i%10 != 0 {
			tr.Answered(&l, client, "stuffer", now, true)
			continue
		}
		tr.Answered(&l, client, "stuffer", now, false)
		tr.StartSessions([]string{fmt.Sprintf("sid=%s%d", sid, i)}, fmt.Sprintf("a%d", i), client, "stuffer", script, ViaLogin, now)
	}
	var got engine.SessionInfo
	for i := 0; i < 100; i += 10 {
		got = tr.Session(fmt.Sprintf("sid=%s%d", sid, i), "harvester", "harvest-get", script, now.Add(time.Minute))
	}
	if got.SwarmAccounts != 10 || got.ClientAccounts != 10 || got.LoginFailurePercent != 90 || !got.ClientChanged || got.DeviceChanged {
		t.Fatalf("%+v", got)
	}
	// People: a browser swarm's pages use many accounts' sessions, whose
	// logins mostly succeeded.
	for i := range 20 {
		client := fmt.Sprintf("p%d", i)
		tr.Attempt(e, client, fmt.Sprintf("u%d", i), "chrome-post", now)
		tr.StartSessions([]string{fmt.Sprintf("sid=%sp%d", sid, i)}, fmt.Sprintf("u%d", i), client, "chrome-post", chrome, ViaLogin, now)
		got = tr.Session(fmt.Sprintf("sid=%sp%d", sid, i), client, "chrome-get", chrome, now.Add(time.Minute))
	}
	if got.SwarmAccounts != 20 || got.LoginFailurePercent != 0 || got.ClientAccounts != 1 {
		t.Fatalf("people: %+v", got)
	}
}

// A second worker, or one restarted, takes the sessions over from the
// event log: where they started, where they moved, how they were used.
func TestSessionSeen(t *testing.T) {
	first, _ := sessionTracker(t)
	second, _ := sessionTracker(t)
	now := time.Now()
	started := first.StartSessions([]string{"sid=" + sid}, first.Account("alice"), "c1", "s1", chrome, ViaLogin, now.Add(-time.Hour))
	second.SeenSession(engine.SessionInfo{Started: started, StartedVia: ViaLogin}, first.Account("alice"), "c1", "s1", chrome, now.Add(-time.Hour))
	got := second.Session("sid="+sid, "c1", "s1", chrome, now)
	if got.ID == "" || got.Via != ViaLogin || got.Age < 3599 || got.ClientChanged || got.DeviceChanged {
		t.Fatalf("taken over: %+v", got)
	}
	if got := second.Session("sid="+sid, "c1", "s1", script, now); !got.DeviceChanged {
		t.Fatalf("the device came along: %+v", got)
	}
	// It moved on the first worker.
	moved, _ := first.RotateSession(got.ID, []string{"sid=" + sid + "-2"}, now)
	second.SeenSession(engine.SessionInfo{ID: got.ID, Moved: moved}, "", "c1", "s1", chrome, now)
	if got := second.Session("sid="+sid+"-2", "c1", "s1", chrome, now); got.ID != moved[0] || got.ClientAccounts != 1 {
		t.Fatalf("moved there: %+v", got)
	}
	// Used from another client there: it counts here.
	second.SeenSession(engine.SessionInfo{ID: got.ID}, "", "c9", "s9", chrome, now)
	if got := second.Session("sid="+sid, "c9", "s9", chrome, now); got.ClientAccounts != 1 || got.SwarmAccounts != 1 {
		t.Fatalf("used there: %+v", got)
	}
	// Logged out there: over here too.
	second.SeenSession(engine.SessionInfo{ID: moved[0], Ended: true}, "", "c1", "s1", chrome, now)
	if got := second.Session("sid="+sid+"-2", "c1", "s1", chrome, now); got.ID != "" {
		t.Fatalf("logged out there: %+v", got)
	}
	// Older than the sessions last, or written wrong: nothing.
	second.SeenSession(engine.SessionInfo{Started: []string{"old=" + strings.Repeat("a", 16)}, StartedVia: ViaLogin}, "x", "c", "s", chrome, now.Add(-25*time.Hour))
	second.SeenSession(engine.SessionInfo{Started: []string{"=x", "nonsense", "b=short"}, StartedVia: ViaLogin}, "x", "c", "s", chrome, now)
	second.SeenSession(engine.SessionInfo{Started: []string{"c=" + strings.Repeat("b", 16)}, StartedVia: "other"}, "x", "c", "s", chrome, now)
	second.sess.mu.Lock()
	n := len(second.sess.m)
	second.sess.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d sessions", n)
	}
}

func TestSessionCallback(t *testing.T) {
	tr, _ := sessionTracker(t)
	if !tr.MatchSessionPath("app.example.com", "GET", "/oauth2/callback/") || tr.MatchSessionPath("app.example.com", "POST", "/oauth2/callback") {
		t.Fatal("the callback path")
	}
	now := time.Unix(1_700_000_000, 0)
	tr.StartSessions([]string{"app=" + sid}, "", "c1", "s1", chrome, ViaCallback, now)
	if got := tr.Session("app="+sid, "c1", "s1", chrome, now); got.Via != ViaCallback || got.ClientAccounts != 1 {
		t.Fatalf("%+v", got)
	}
	// Another worker's: no account even if the event names one.
	other, _ := sessionTracker(t)
	other.SeenSession(engine.SessionInfo{Started: []string{"app=" + tr.sessionID("app", sid)}, StartedVia: ViaCallback}, "acct", "c1", "s1", chrome, time.Now())
	other.sess.mu.Lock()
	ss := other.sess.m[tr.sessionID("app", sid)]
	other.sess.mu.Unlock()
	if ss == nil || ss.account != "" {
		t.Fatalf("%+v", ss)
	}
}

func TestSessionsOff(t *testing.T) {
	tr, _ := tracker(10 * time.Minute)
	tr.WithSessions(0, nil)
	now := time.Now()
	if tr.SessionsOn() || tr.SessionTTL() != 0 || tr.MatchSessionPath("", "GET", "/") ||
		tr.StartSessions([]string{"sid=" + sid}, "a", "c", "s", chrome, ViaLogin, now) != nil ||
		tr.Session("sid="+sid, "c", "s", chrome, now).ID != "" || func() bool { m, e := tr.RotateSession("x", nil, now); return m != nil || e }() {
		t.Fatal("sessions off")
	}
	tr.SeenSession(engine.SessionInfo{ID: "x"}, "", "", "", chrome, now)
	var none *Tracker
	if none.SessionsOn() || none.SessionTTL() != 0 || none.MatchSessionPath("", "GET", "/") {
		t.Fatal("no tracker")
	}
}

func TestSessionsBounded(t *testing.T) {
	tr, _ := sessionTracker(t)
	now := time.Unix(1_700_000_000, 0)
	for i := range maxSessions + 50 {
		tr.StartSessions([]string{fmt.Sprintf("sid=%s%d", sid, i)}, "", fmt.Sprintf("c%d", i), "s", chrome, ViaCallback, now)
	}
	for i := range 2 * maxSessionNames {
		tr.StartSessions([]string{fmt.Sprintf("n%d=%s", i, sid)}, "", "c", "s", chrome, ViaCallback, now)
	}
	tr.sess.mu.Lock()
	defer tr.sess.mu.Unlock()
	if len(tr.sess.m) > maxSessions || len(*tr.sess.names.Load()) > maxSessionNames {
		t.Fatalf("%d sessions, %d names", len(tr.sess.m), len(*tr.sess.names.Load()))
	}
}
