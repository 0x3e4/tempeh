package edge

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/login"
)

const testSID = "0123456789abcdef0123"

func (h *harness) getWith(path, cookie string, hdr map[string]string) events.Event {
	h.t.Helper()
	req, _ := http.NewRequest("GET", h.front.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	_, ev := h.do(h.front.Client(), req)
	return ev
}

// A good login's cookie is a session: the requests that carry it say so,
// a rule reads it, it moves with the cookie, and the log has no account.
func TestSessionAfterLogin(t *testing.T) {
	h := withRules(t, `  - id: moved-session
    when: session.known && session.device_changed && session.via == "login" && session.age >= 0
    action: block
`, "")
	h.srv.Logins = login.New([]login.Endpoint{{Path: "/cookie", Method: "POST", Account: "email"}}, 10*time.Minute, []byte("key")).
		WithSessions(24*time.Hour, nil)

	_, ev := h.postLogin("/cookie?set="+url.QueryEscape("sid="+testSID+"; Path=/; HttpOnly"), "a@example.com")
	s := ev.Request.Session
	if ev.Request.Login.Failed || len(s.Started) != 1 || !strings.HasPrefix(s.Started[0], "sid=") || s.StartedVia != login.ViaLogin {
		t.Fatalf("the login: %+v %+v", ev.Request.Login, s)
	}
	id := strings.TrimPrefix(s.Started[0], "sid=")

	ev = h.getWith("/page", "theme=dark; sid="+testSID, aBrowser)
	if s := ev.Request.Session; s.ID != id || s.Via != login.ViaLogin || s.DeviceChanged || s.ClientChanged || ev.Decision.Action == "block" {
		t.Fatalf("the same browser: %+v %+v", s, ev.Decision)
	}
	// HTTP/2 sends a header line per cookie.
	req, _ := http.NewRequest("GET", h.front.URL+"/page", nil)
	for k, v := range aBrowser {
		req.Header.Set(k, v)
	}
	req.Header.Add("Cookie", "theme=dark")
	req.Header.Add("Cookie", "sid="+testSID)
	if _, ev := h.do(h.front.Client(), req); ev.Request.Session.ID != id {
		t.Fatalf("cookies on two lines: %+v", ev.Request.Session)
	}

	// The cookie in a script, after the login in a browser.
	ev = h.getWith("/page", "sid="+testSID, map[string]string{"User-Agent": "python-requests/2.32.3", "Accept": "*/*"})
	if s := ev.Request.Session; !s.DeviceChanged || !matched(ev, "moved-session") {
		t.Fatalf("handed to a script: %+v %+v", s, ev.Decision)
	}

	// The app sets the cookie anew: the session follows it.
	ev = h.getWith("/cookie?set="+url.QueryEscape("sid="+testSID+"-new"), "sid="+testSID, aBrowser)
	moved := ev.Request.Session.Moved
	if len(moved) != 1 {
		t.Fatalf("not moved: %+v", ev.Request.Session)
	}
	if ev = h.getWith("/page", "sid="+testSID+"-new", aBrowser); ev.Request.Session.ID != moved[0] || ev.Request.Session.Via != login.ViaLogin {
		t.Fatalf("the new cookie: %+v", ev.Request.Session)
	}

	// The account is in memory only: the session's requests don't name it.
	b, _ := json.Marshal(ev.Request)
	if pseudonym := h.srv.Logins.Account("a@example.com"); strings.Contains(string(b), pseudonym) || strings.Contains(string(b), testSID) {
		t.Fatalf("the account or the cookie in the record: %s", b)
	}
}

func matched(ev events.Event, rule string) bool {
	for _, m := range ev.Decision.Matches {
		if m.Rule == rule {
			return true
		}
	}
	return false
}

// A login's answer withheld (limits.session_cookies) set no cookie at the
// client: it starts no session.
func TestSessionNotFromWithheldAnswer(t *testing.T) {
	h := newHarness(t, "limits: {session_cookies: [sid]}\n")
	h.srv.Logins = login.New([]login.Endpoint{{Path: "/cookie", Method: "POST", Account: "email"}}, 10*time.Minute, []byte("key")).
		WithSessions(24*time.Hour, nil)
	odd := "a.b.c.d.e.f.g.h.i.j" // a session cookie that is no session id
	_, ev := h.postLogin("/cookie?set="+url.QueryEscape("sid="+odd), "a@example.com")
	if len(ev.Request.Session.Started) != 0 {
		t.Fatalf("withheld, started %+v", ev.Request.Session)
	}
	if ev = h.getWith("/page", "sid="+odd, aBrowser); ev.Request.Session.ID != "" {
		t.Fatalf("%+v", ev.Request.Session)
	}
}

// login-swarm: ten accounts from one swarm are people on the same browser
// while their logins succeed, and a list of stolen passwords when most
// fail.
func TestLoginSwarmNeedsFailures(t *testing.T) {
	for name, c := range map[string]struct {
		path string
		want bool
	}{
		"people":   {"/cookie", false},
		"stuffing": {"/status/401", true},
	} {
		h := newHarness(t, "")
		h.srv.Logins = login.New([]login.Endpoint{{Path: c.path, Method: "POST", Account: "email", FailureStatus: []int{401}}}, 10*time.Minute, []byte("key"))
		var ev events.Event
		for i := range 11 {
			_, ev = h.postLogin(c.path, fmt.Sprintf("user%d@example.com", i))
		}
		if got := matched(ev, "login-swarm"); got != c.want {
			t.Errorf("%s: login-swarm %v, %+v", name, got, ev.Request.Login)
		}
	}
}

// A failed login starts nothing, whatever cookie the answer sets.
func TestSessionNotAfterFailedLogin(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Logins = login.New([]login.Endpoint{{Path: "/cookie", Method: "POST", Account: "email", SuccessStatus: []int{302}}}, 10*time.Minute, []byte("key")).
		WithSessions(24*time.Hour, nil)
	_, ev := h.postLogin("/cookie?set="+url.QueryEscape("sid="+testSID), "a@example.com")
	if !ev.Request.Login.Failed || len(ev.Request.Session.Started) != 0 {
		t.Fatalf("%+v %+v", ev.Request.Login, ev.Request.Session)
	}
	if ev = h.getWith("/page", "sid="+testSID, aBrowser); ev.Request.Session.ID != "" {
		t.Fatalf("%+v", ev.Request.Session)
	}
}

// An identity provider's callback starts the app's session, without an
// account; and with no login endpoint at all.
func TestSessionFromCallback(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Logins = login.New(nil, 10*time.Minute, []byte("key")).
		WithSessions(24*time.Hour, []login.SessionPath{{Path: "/cookie/callback", Method: "GET"}})
	ev := h.getWith("/cookie/callback?set="+url.QueryEscape("app="+testSID), "", aBrowser)
	if s := ev.Request.Session; len(s.Started) != 1 || s.StartedVia != login.ViaCallback {
		t.Fatalf("the callback: %+v", s)
	}
	if ev = h.getWith("/page", "app="+testSID, aBrowser); ev.Request.Session.Via != login.ViaCallback || ev.Request.Session.ClientAccounts != 1 {
		t.Fatalf("after it: %+v", ev.Request.Session)
	}
	// Another path's cookie is none.
	h.getWith("/cookie/other?set="+url.QueryEscape("other="+testSID), "", aBrowser)
	if ev = h.getWith("/page", "other="+testSID, aBrowser); ev.Request.Session.ID != "" {
		t.Fatalf("not a callback: %+v", ev.Request.Session)
	}
}

// A login that hides which account the app takes starts a session of no
// account: four such logins with one decoy are four accounts' sessions to
// whoever uses them, not one.
func TestSessionAmbiguousLoginNoAccount(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Logins = login.New([]login.Endpoint{{Path: "/cookie", Method: "POST", Account: "email"}}, 10*time.Minute, []byte("key")).
		WithSessions(24*time.Hour, nil)
	for i := range 4 {
		sid := fmt.Sprintf("%s%d", testSID, i)
		_, ev := h.postLogin("/cookie?email=decoy@example.com&set="+url.QueryEscape("sid="+sid+"; Path=/"), fmt.Sprintf("u%d@example.com", i))
		if !ev.Request.Login.AccountAmbiguous || len(ev.Request.Session.Started) != 1 {
			t.Fatalf("login %d: %+v %+v", i, ev.Request.Login, ev.Request.Session)
		}
	}
	var ev events.Event
	for i := range 4 {
		ev = h.getWith("/account", fmt.Sprintf("sid=%s%d", testSID, i), aBrowser)
	}
	if s := ev.Request.Session; s.ClientAccounts != 4 || s.SwarmAccounts != 4 {
		t.Errorf("the harvester: %+v", s)
	}
}
