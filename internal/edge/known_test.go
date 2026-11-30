package edge

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/geo"
	"github.com/0x3e4/tempeh/internal/login"
)

// An account's good logins are learned; then a login from a country new
// to it is unusual before the upstream sees it, and the session it starts
// says so. A failed login teaches nothing.
func TestUnusualLogin(t *testing.T) {
	h := withRules(t, `  - id: after-unusual-login
    when: session.known && "new_country" in session.login_unusual
    action: block
  - id: jet-faster
    when: login.attempt && login.travel_kmh > 1000 && login.travel_from != ""
    score: 1
`, "trusted_proxies: [127.0.0.1]\ngeoip: {header: CF-IPCountry}\n")
	h.srv.Logins = login.New([]login.Endpoint{
		{Path: "/cookie", Method: "POST", Account: "email"},
		{Path: "/status/401", Method: "POST", Account: "email", FailureStatus: []int{401}},
	}, 10*time.Minute, []byte("key")).WithSessions(24*time.Hour, nil)
	h.srv.Known = login.NewKnown(login.KnownOptions{Learn: 2}).WithDistance(geo.Distance)
	post := func(path, country string) events.Event {
		t.Helper()
		req, _ := http.NewRequest("POST", h.front.URL+path, strings.NewReader(url.Values{"email": {"ann@example.com"}, "password": {"hunter2"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range aBrowser {
			req.Header.Set(k, v)
		}
		req.Header.Set("CF-IPCountry", country)
		_, ev := h.do(h.front.Client(), req)
		return ev
	}
	logIn := func(country, sid string) events.Event {
		return post("/cookie?set="+url.QueryEscape("sid="+sid+"; Path=/; HttpOnly"), country)
	}
	for i, sid := range []string{testSID + "a", testSID + "b"} {
		ev := logIn("AT", sid)
		if l := ev.Request.Login; !l.Good || l.KnownLogins != i || len(l.Unusual) != 0 {
			t.Fatalf("learning, login %d: %+v", i, l)
		}
	}
	// A failed login from abroad: not learned.
	if ev := post("/status/401", "BR"); !ev.Request.Login.Failed || ev.Request.Login.Good || !slices.Equal(ev.Request.Login.Unusual, []string{"new_country", "fast_travel"}) {
		t.Fatalf("failed from abroad: %+v", ev.Request.Login)
	}
	// Brazil seconds after Austria: a new country, and no one gets there so fast.
	ev := logIn("BR", testSID+"c")
	if l := ev.Request.Login; !l.Good || l.KnownLogins != 2 || !slices.Equal(l.Unusual, []string{"new_country", "fast_travel"}) ||
		l.TravelFrom != "AT" || l.TravelKM < 6000 || len(ev.Request.Session.Started) != 1 || !matched(ev, "jet-faster") {
		t.Fatalf("from abroad: %+v %+v", l, ev.Request.Session)
	}
	// Its session's requests say so; the earlier session's do not.
	if ev := h.getWith("/page", "sid="+testSID+"c", aBrowser); !slices.Equal(ev.Request.Session.LoginUnusual, []string{"new_country", "fast_travel"}) || !matched(ev, "after-unusual-login") {
		t.Errorf("the unusual login's session: %+v %v", ev.Request.Session, ev.Decision.Matches)
	}
	if ev := h.getWith("/page", "sid="+testSID+"a", aBrowser); len(ev.Request.Session.LoginUnusual) != 0 || matched(ev, "after-unusual-login") {
		t.Errorf("a usual login's session: %+v", ev.Request.Session)
	}
	// Learned: from there again, it is usual.
	if ev := logIn("BR", testSID+"d"); len(ev.Request.Login.Unusual) != 0 || ev.Request.Login.KnownLogins != 3 || ev.Request.Login.TravelKM != 0 {
		t.Errorf("again from abroad: %+v", ev.Request.Login)
	}
	// Austria again at once: known, but not reached that fast.
	if ev := logIn("AT", testSID+"e"); !slices.Equal(ev.Request.Login.Unusual, []string{"fast_travel"}) || ev.Request.Login.TravelFrom != "BR" {
		t.Errorf("back home at once: %+v", ev.Request.Login)
	}
	// Another worker's event teaches this one.
	other := ev.Request
	other.Login = ev.Request.Login
	other.Login.Account = h.srv.Logins.Account("bob@example.com")
	other.Login.Good = true
	other.Client.Country = "FR"
	for range 2 {
		LearnLogin(h.srv.Known, &other, time.Now())
		other.Time = other.Time.Add(time.Second)
	}
	if j := h.srv.Known.Judge(other.Login.Account, login.Place{Country: "FR"}, time.Now()); j.Known == 0 {
		t.Errorf("another worker's good login: %+v", j)
	}
}
