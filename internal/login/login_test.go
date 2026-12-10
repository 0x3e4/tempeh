package login

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

func tracker(window time.Duration) (*Tracker, *Endpoint) {
	t := New([]Endpoint{{Host: "*.example.com", Path: "/login", Method: "POST", FailureStatus: []int{401}}}, window, []byte("key"))
	return t, t.endpoints[0]
}

func TestAccountIn(t *testing.T) {
	gz := func(s string) string {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		w.Write([]byte(s))
		w.Close()
		return b.String()
	}
	for _, c := range []struct{ body, ctype, enc, query, field, want string }{
		// What an app reads, tempeh reads: broken escapes, ";", case,
		// compression, multipart and the query.
		{"email=a%40b.c;x=%zz", "application/x-www-form-urlencoded", "", "", "email", "a@b.c"},
		{"x=%zz&Email=a", "application/x-www-form-urlencoded", "", "", "email", "a"},
		{"email=a&email=b", "application/x-www-form-urlencoded", "", "", "email", "a\nb"},
		{"email=a&email=a", "application/x-www-form-urlencoded", "", "", "email", "a"},
		{"", "", "", "email=q%40x", "email", "q@x"},
		{"email=a", "application/x-www-form-urlencoded", "", "email=b", "email", "a\nb"},
		{gz("email=z"), "application/x-www-form-urlencoded", "gzip", "", "email", "z"},
		{"email=z", "application/x-www-form-urlencoded", "br", "", "email", ""},
		{"--b\r\nContent-Disposition: form-data; name=\"EMAIL\"\r\n\r\nm@x\r\n--b--\r\n", "multipart/form-data; boundary=b", "", "", "email", "m@x"},
		{`{"Email":"j@x"}`, "application/json", "", "", "email", "j@x"},
		{`{"User":{"EMAIL":"n@x"}}`, "application/json", "", "", "user.email", "n@x"},
	} {
		names, _ := Accounts([]byte(c.body), c.ctype, c.enc, c.query, c.field)
		if got := strings.Join(names, "\n"); got != c.want {
			t.Errorf("%q %s %s ?%s %s: %q, want %q", c.body, c.ctype, c.enc, c.query, c.field, got, c.want)
		}
	}
	for _, c := range []struct{ body, ctype, field, want string }{
		{"email=Me%40Example.com+&password=x", "application/x-www-form-urlencoded", "email", "me@example.com"},
		{"email=a", "application/x-www-form-urlencoded; charset=utf-8", "email", "a"},
		{`{"email":" Me@Example.com "}`, "application/json", "email", "me@example.com"},
		{`{"user":{"email":"a@b"}}`, "application/json; charset=utf-8", "user.email", "a@b"},
		{`{"user":{"email":"a@b"}}`, "application/vnd.api+json", "user.email", "a@b"},
		{`{"email":12}`, "application/json", "email", ""},
		{`{"user":"x"}`, "application/json", "user.email", ""},
		{`not json`, "application/json", "email", ""},
		{"", "application/json", "email", ""},
		{"email=a", "text/plain", "email", ""},
		{"email=a", "application/x-www-form-urlencoded", "", ""},
		// As leniently as the most lenient backend: PHP reads these as forms.
		{"email=a", "application/x-www-form-urlencoded,x", "email", "a"},
		{"email=a", "application/x-www-form-urlencoded x", "email", "a"},
		{"email=a", "\xa0application/x-www-form-urlencoded\t;charset=utf-8", "email", "a"},
		{"--b\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nm@x\r\n--b--\r\n", "multipart/form-data; boundary*=utf-8''b", "email", ""},
	} {
		names, _ := Accounts([]byte(c.body), c.ctype, "", "", c.field)
		if got := strings.Join(names, "\n"); got != c.want {
			t.Errorf("%q %s %s: %q, want %q", c.body, c.ctype, c.field, got, c.want)
		}
	}
}

func TestMatch(t *testing.T) {
	tr, e := tracker(time.Minute)
	for _, c := range []struct {
		host, method, path string
		want               bool
	}{
		{"id.example.com", "POST", "/login", true},
		{"a.b.example.com", "POST", "/login", true},
		{"example.com", "POST", "/login", false},
		{"id.example.com", "GET", "/login", false},
		{"id.example.com", "POST", "/logout", false},
		{"evilexample.com", "POST", "/login", false},
		{"id.example.com", "POST", "/Login", true},
		{"id.example.com", "POST", "/login/", true},
		{"id.example.com", "POST", "/login;jsessionid=1", true},
		{"id.example.com", "post", "/login", true},
		{"id.example.com", "POST", "/login/x", false},
	} {
		if got := tr.Match(c.host, c.method, c.path) == e; got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
	var none *Tracker
	if none.Match("a", "POST", "/login") != nil {
		t.Error("a nil tracker matched")
	}
	none.Seen(tr.Attempt(e, "c", "a", "", time.Now()), "c", "", time.Now())
}

func TestPseudonyms(t *testing.T) {
	a, _ := tracker(time.Minute)
	b := New(nil, time.Minute, []byte("other key"))
	name := "me@example.com"
	if got := a.Account(name); len(got) != 16 || got == b.Account(name) || got == a.Account("you@example.com") {
		t.Errorf("%q %q", got, b.Account(name))
	}
	if a.Account("") != "" {
		t.Error("an empty name got a pseudonym")
	}
}

func TestSignals(t *testing.T) {
	tr, e := tracker(10 * time.Minute)
	now := time.Unix(1_700_000_000, 0)

	// One client works through a list.
	var l = tr.Attempt(e, "c1", "a0", "s1", now)
	tr.Answered(&l, "c1", "s1", now, false)
	for i := 1; i < 6; i++ {
		l = tr.Attempt(e, "c1", fmt.Sprintf("a%d", i), "s1", now)
		tr.Answered(&l, "c1", "s1", now, true)
	}
	if l.ClientAccounts != 6 || l.ClientAttempts != 6 || l.SwarmAccounts != 6 || l.SwarmAttempts != 6 || l.SwarmFailures != 4 || l.AccountClients != 1 {
		t.Errorf("spray: %+v", l)
	}
	if p := l.SwarmFailurePercent(); p != 80 { // 4 of the 5 answered: the last is not yet
		t.Errorf("the swarm's failure percent: %d", p)
	}
	// Many clients go for one account.
	for i := range 4 {
		l = tr.Attempt(e, fmt.Sprintf("c%d", i+10), "target", "", now)
		tr.Answered(&l, fmt.Sprintf("c%d", i+10), "", now, true)
	}
	l = tr.Attempt(e, "c20", "target", "", now)
	if l.AccountClients != 5 || l.AccountFailures != 4 || l.ClientAccounts != 1 || l.ClientFailures != 0 {
		t.Errorf("targeted: %+v", l)
	}
	if l.GlobalAttempts != 11 || l.GlobalFailures != 9 {
		t.Errorf("global: %+v", l)
	}
	// An attempt without an account still counts for its client.
	if l = tr.Attempt(e, "c30", "", "", now); l.ClientAttempts != 1 || l.ClientAccounts != 0 {
		t.Errorf("no account: %+v", l)
	}
}

// Nobody stays locked out: counts fade with the window.
func TestSignalsFade(t *testing.T) {
	tr, e := tracker(time.Minute)
	start := time.Unix(1_700_000_040, 0) // the start of a window
	for range 10 {
		l := tr.Attempt(e, "c", "a", "", start)
		tr.Answered(&l, "c", "", start, true)
	}
	half := tr.Attempt(e, "c", "a", "", start.Add(90*time.Second))
	if half.ClientFailures != 5 {
		t.Errorf("half a window on: %+v", half)
	}
	later := tr.Attempt(e, "c", "a", "", start.Add(5*time.Minute))
	if later.ClientFailures != 0 || later.ClientAttempts != 1 || later.AccountFailures != 0 {
		t.Errorf("five windows on: %+v", later)
	}
}

// A second worker counts what the first one saw, from its events.
func TestSeen(t *testing.T) {
	first, e := tracker(10 * time.Minute)
	second, e2 := tracker(10 * time.Minute)
	now := time.Unix(1_700_000_000, 0)
	l := first.Attempt(e, "c", "a", "s", now)
	l.Failed = true
	second.Seen(l, "c", "s", now)
	got := second.Attempt(e2, "c", "b", "s", now)
	if got.ClientAttempts != 2 || got.ClientFailures != 1 || got.ClientAccounts != 2 || got.SwarmAccounts != 2 {
		t.Errorf("%+v", got)
	}
	// Older than the windows: nothing, however it got here.
	old := now.Add(-time.Hour)
	second.Seen(l, "c2", "", old)
	second.Seen(l, "c2", "", now)
	if st := second.Attempt(e2, "c2", "z", "", now); st.ClientAttempts != 2 {
		t.Errorf("old event counted: %+v", st)
	}
}

func TestConcurrency(t *testing.T) {
	e := Endpoint{Path: "/login", Concurrency: 2}
	New([]Endpoint{e}, time.Minute, nil)
	tr := New([]Endpoint{{Path: "/login", Concurrency: 2}}, time.Minute, nil)
	ep := tr.endpoints[0]
	if !ep.Acquire() || !ep.Acquire() {
		t.Fatal("the places are free")
	}
	if ep.Acquire() {
		t.Error("a third place")
	}
	ep.Release()
	if !ep.Acquire() {
		t.Error("a place given back")
	}
	free := Endpoint{}
	if !free.Acquire() {
		t.Error("no bound")
	}
	free.Release()
}

func TestBounded(t *testing.T) {
	tr, e := tracker(time.Minute)
	now := time.Unix(1_700_000_000, 0)
	for i := range 3 * maxSeen {
		tr.Attempt(e, "c", fmt.Sprintf("a%d", i), "", now)
	}
	if l := tr.Attempt(e, "c", "again", "", now); l.ClientAccounts != maxSeen {
		t.Errorf("accounts of a client: %d", l.ClientAccounts)
	}
}

// A decoy next to the real name doesn't make a new account of the pair:
// each name counts, and the request says it is ambiguous.
func TestDecoyAccount(t *testing.T) {
	names, ambiguous := Accounts([]byte("email=victim%40x"), "application/x-www-form-urlencoded", "", "email=decoy1", "email")
	if strings.Join(names, ",") != "decoy1,victim@x" || !ambiguous {
		t.Fatalf("%v %v", names, ambiguous)
	}
	// The real name where tempeh can't read it, a decoy in the query.
	if names, ambiguous := Accounts([]byte("--x\r\n"), "multipart/form-data; boundary=a; boundary=x", "", "email=decoy", "email"); len(names) != 1 || !ambiguous {
		t.Fatalf("hidden body: %v %v", names, ambiguous)
	}
	if _, ambiguous := Accounts([]byte("email=me"), "application/x-www-form-urlencoded", "", "", "email"); ambiguous {
		t.Fatal("one name in the body is not ambiguous")
	}

	tr, e := tracker(time.Minute)
	now := time.Now()
	for i := range 6 {
		decoy := tr.Account(fmt.Sprintf("decoy%d", i))
		l := tr.AttemptAll(e, fmt.Sprintf("c%d", i), []string{decoy, tr.Account("victim@x")}, "", now)
		tr.Answered(&l, fmt.Sprintf("c%d", i), "", now, true)
	}
	l := tr.AttemptAll(e, "c9", []string{tr.Account("decoy9"), tr.Account("victim@x")}, "", now)
	if l.AccountFailures != 6 || l.AccountClients != 7 {
		t.Fatalf("the victim behind decoys: %d failures from %d clients", l.AccountFailures, l.AccountClients)
	}
	if l.ClientAttempts != 1 || l.ClientAccounts != 2 {
		t.Fatalf("one login, two names: %d attempts, %d accounts", l.ClientAttempts, l.ClientAccounts)
	}
}

// Regression: decoys can't push the real name out of the eight accounts a
// login counts for. PHP, Rails and Django take the last value, Go and
// Flask the first, so both ends are always kept, whatever is in between.
func TestManyDecoys(t *testing.T) {
	form := func(vals ...string) []byte {
		var parts []string
		for _, v := range vals {
			parts = append(parts, "email="+v)
		}
		return []byte(strings.Join(parts, "&") + "&password=guess")
	}
	decoys := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("decoy%d", i))
		}
		return out
	}
	for name, c := range map[string]struct {
		body  []byte
		query string
	}{
		"eight before":         {form(append(decoys(8), "victim")...), ""},
		"eight after":          {form(append([]string{"victim"}, decoys(8)...)...), ""},
		"middle and last":      {form(append(append(decoys(3), "victim"), append(decoys(8)[3:], "victim")...)...), ""},
		"in the query, last":   {form(decoys(8)...), "email=decoy9&email=victim"},
		"twenty in the middle": {form(append(append([]string{"victim"}, decoys(20)...), "victim")...), ""},
	} {
		names, ambiguous := Accounts(c.body, "application/x-www-form-urlencoded", "", c.query, "email")
		if !slices.Contains(names, "victim") || !ambiguous || len(names) > maxAccounts {
			t.Errorf("%s: %v ambiguous %v", name, names, ambiguous)
		}
	}
	if names, _ := Accounts(form(decoys(12)...), "application/x-www-form-urlencoded", "", "", "email"); len(names) != maxAccounts {
		t.Errorf("twelve decoys count as %d accounts, want %d", len(names), maxAccounts)
	}
}

// A swarm that tries three accounts every ten minutes stays under every
// count of the window and shows over the long one.
func TestLongWindowSlowSwarm(t *testing.T) {
	tr, e := tracker(10 * time.Minute)
	tr.WithLong(24 * time.Hour)
	start := time.Unix(1_700_000_000, 0)
	var l engine.LoginInfo
	n := 0
	for at := start; at.Before(start.Add(8 * time.Hour)); at = at.Add(200 * time.Second) {
		client := fmt.Sprintf("c%d", n)
		l = tr.Attempt(e, client, fmt.Sprintf("a%d", n), "tool", at)
		tr.Answered(&l, client, "tool", at, true)
		n++
	}
	if l.SwarmAccounts > 6 || l.SwarmFailures > 6 {
		t.Errorf("the window saw a crowd: %+v", l)
	}
	if l.SwarmLongAttempts != n || l.SwarmLongFailures != n-1 || l.SwarmLongAccounts != min(n, maxSeen) {
		t.Errorf("the long window over %d logins: %+v", n, l)
	}
	if p := l.SwarmLongFailurePercent(); p < 95 {
		t.Errorf("failure percent %d", p)
	}
	// People on the same browser: many accounts, a few of them failing.
	for i := range 300 {
		l = tr.Attempt(e, fmt.Sprintf("p%d", i), fmt.Sprintf("u%d", i), "chrome", start.Add(time.Duration(i)*time.Minute))
		tr.Answered(&l, fmt.Sprintf("p%d", i), "chrome", start.Add(time.Duration(i)*time.Minute), i%10 == 0)
	}
	if l.SwarmLongAccounts < 20 || l.SwarmLongFailurePercent() > 15 {
		t.Errorf("people: %+v, %d%%", l, l.SwarmLongFailurePercent())
	}
}

// The long window fades bucket by bucket: what a swarm did leaves it a day
// later, and the bucket at its edge counts for what is left of it.
func TestLongWindowFades(t *testing.T) {
	tr, e := tracker(10 * time.Minute)
	tr.WithLong(24 * time.Hour)
	start := time.Unix(1_700_002_800, 0) // the start of an hour
	for i := range 10 {
		l := tr.Attempt(e, "c", fmt.Sprintf("a%d", i), "s", start)
		tr.Answered(&l, "c", "s", start, true)
	}
	read := func(at time.Time) engine.LoginInfo {
		c := tr.swarmsLong.read("s", at)
		return engine.LoginInfo{SwarmLongAttempts: c.attempts, SwarmLongFailures: c.failures, SwarmLongAnswered: c.answered, SwarmLongAccounts: c.seen}
	}
	if got := read(start.Add(23 * time.Hour)); got.SwarmLongFailures != 10 || got.SwarmLongAccounts != 10 {
		t.Errorf("within the day: %+v", got)
	}
	if got := read(start.Add(24*time.Hour + 30*time.Minute)); got.SwarmLongFailures != 5 || got.SwarmLongAccounts != 10 {
		t.Errorf("half its bucket left: %+v", got)
	}
	if got := read(start.Add(25 * time.Hour)); got.SwarmLongFailures != 0 || got.SwarmLongAttempts != 0 || got.SwarmLongAccounts != 0 {
		t.Errorf("a day and its bucket on: %+v", got)
	}
}

// A long window no longer than the window is off, and so is none.
func TestLongWindowOff(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for _, long := range []time.Duration{0, 10 * time.Minute, -time.Hour} {
		tr, e := tracker(10 * time.Minute)
		tr.WithLong(long)
		l := tr.Attempt(e, "c", "a", "s", now)
		tr.Answered(&l, "c", "s", now, true)
		tr.Seen(l, "c2", "s", now)
		if l = tr.Attempt(e, "c", "b", "s", now); tr.Long() != 0 || l.SwarmLongAttempts != 0 || l.SwarmAccounts != 2 {
			t.Errorf("%v: long %v, %+v", long, tr.Long(), l)
		}
	}
	if (*Tracker)(nil).Long() != 0 {
		t.Error("no tracker, a long window")
	}
	tr, _ := tracker(10 * time.Minute)
	if tr.WithLong(30*24*time.Hour).Long() != MaxLongWindow {
		t.Errorf("long window %v", tr.Long())
	}
}

// A worker restarted, or another one, counts the logins of the last day
// from the event log into the long window, and only into the window what
// is inside it.
func TestLongWindowSeen(t *testing.T) {
	first, e := tracker(10 * time.Minute)
	second, e2 := tracker(10 * time.Minute)
	second.WithLong(24 * time.Hour)
	now := time.Now()
	l := first.Attempt(e, "c", "a", "s", now)
	l.Failed = true
	second.Seen(l, "c", "s", now.Add(-12*time.Hour))
	second.Seen(l, "c", "s", now.Add(-48*time.Hour))
	got := second.Attempt(e2, "c", "b", "s", now)
	if got.SwarmLongAttempts != 2 || got.SwarmLongFailures != 1 || got.SwarmLongAccounts != 2 {
		t.Errorf("long: %+v", got)
	}
	if got.SwarmAccounts != 1 || got.ClientAttempts != 1 {
		t.Errorf("the window counted yesterday: %+v", got)
	}
}

// A client that makes up a new look for every login can't grow the long
// table past its bound.
func TestLongWindowBounded(t *testing.T) {
	tr, e := tracker(time.Minute)
	tr.WithLong(24 * time.Hour)
	now := time.Unix(1_700_000_000, 0)
	for i := range maxLongKeys + 100 {
		tr.Attempt(e, "c", "a", fmt.Sprintf("s%d", i), now)
	}
	if n := len(tr.swarmsLong.m); n > maxLongKeys {
		t.Errorf("%d swarms kept", n)
	}
}

func TestFailurePercentBounded(t *testing.T) {
	l := engine.LoginInfo{SwarmLongAnswered: 2, SwarmLongFailures: 3, GlobalAnswered: 0, GlobalFailures: 4}
	if l.SwarmLongFailurePercent() != 100 || l.FailurePercent() != 0 {
		t.Errorf("%d %d", l.SwarmLongFailurePercent(), l.FailurePercent())
	}
}

// A login dated in the future, from another worker's clock or log, counts
// as now: it can't move the window ahead of the logins that come now.
func TestSeenFromTheFuture(t *testing.T) {
	tr, e := tracker(time.Minute)
	l := tr.Attempt(e, "c", "a", "", time.Now())
	tr.Seen(l, "c", "", time.Now().AddDate(10, 0, 0))
	if got := tr.Attempt(e, "c", "a", "", time.Now()); got.ClientAttempts != 3 {
		t.Fatalf("now after a login from the future: %d attempts", got.ClientAttempts)
	}
}

// What tells a failed login, for identity providers that answer both with
// the same status; the presets fill in what is not set.
func TestFailedByAnswer(t *testing.T) {
	check := func(e Endpoint) Endpoint {
		t.Helper()
		if err := e.Check(); err != nil {
			t.Fatal(err)
		}
		return e
	}
	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		w.Write([]byte(s))
		w.Close()
		return b.Bytes()
	}
	authentik := check(Endpoint{Path: "/api/v3/flows/executor/default-authentication-flow", IdP: "authentik"})
	keycloak := check(Endpoint{Path: "/realms/main/login-actions/authenticate", IdP: "Keycloak"})
	adfs := check(Endpoint{Path: "/adfs/ls", IdP: "adfs"})
	own := check(Endpoint{Path: "/login", IdP: "adfs", Account: "login", FailureBody: "Wrong password"})
	if authentik.Account != "uid_field" || keycloak.Account != "username" || adfs.Account != "UserName" || own.Account != "login" ||
		len(own.SuccessStatus) != 0 || own.FailureBody != "Wrong password" {
		t.Fatalf("presets: %+v %+v %+v %+v", authentik, keycloak, adfs, own)
	}
	for _, tc := range []struct {
		name string
		e    Endpoint
		a    Answer
		want bool
	}{
		{"authentik error", authentik, Answer{Status: 200, Body: []byte(`{"component":"ak-stage-password","response_errors":{"password":[{"string":"Invalid password"}]}}`)}, true},
		{"authentik next stage", authentik, Answer{Status: 200, Body: []byte(`{"component":"xak-flow-redirect","to":"/"}`)}, false},
		{"authentik gzip", authentik, Answer{Status: 200, Body: gz(`{"response_errors":{}}`), Encoding: "gzip"}, true},
		{"keycloak form again", keycloak, Answer{Status: 200, Body: []byte(`<span id="input-error" aria-live="polite">Invalid username or password.</span>`)}, true},
		{"keycloak redirect", keycloak, Answer{Status: 302, Location: "https://app.example.com/cb?code=x"}, false},
		{"keycloak 401 still", keycloak, Answer{Status: 401}, true},
		{"adfs form again", adfs, Answer{Status: 200}, true},
		{"adfs good", adfs, Answer{Status: 302}, false},
		{"adfs server error", adfs, Answer{Status: 503}, false},
		{"adfs too many", adfs, Answer{Status: 429}, false},
		{"own body", own, Answer{Status: 200, Body: []byte("Wrong password, try again")}, true},
	} {
		if got := tc.e.Failed(tc.a); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	for _, bad := range []Endpoint{
		{Path: "/login", IdP: "okta-ish"},
		{Path: "/login", SuccessStatus: []int{99}},
		{Path: "/login", FailureBody: strings.Repeat("x", 201)},
	} {
		if err := bad.Check(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if !own.ReadsBody() || adfs.ReadsBody() {
		t.Error("ReadsBody")
	}
}

// What tells a failed login, in the words the dashboard shows: the
// statuses, a status other than a good one's, a redirect, an answer.
func TestFailureSays(t *testing.T) {
	for _, c := range []struct {
		e    Endpoint
		want string
	}{
		{Endpoint{Path: "/login"}, "status 401 or 403"},
		{Endpoint{Path: "/login", IdP: "adfs"}, "status 401 or 403, or any status but 302"},
		{Endpoint{Path: "/login", IdP: "authentik"}, `status 401 or 403, or an answer holding "response_errors"`},
		{Endpoint{Path: "/login", FailureLocation: "/login?error", FailureBody: "bad password"},
			`status 401 or 403, a redirect to “/login?error”, or an answer holding “bad password”`},
		{Endpoint{Path: "/login", FailureStatus: []int{400, 401, 422}}, "status 400, 401 or 422"},
	} {
		e := c.e
		if err := e.Check(); err != nil {
			t.Fatal(err)
		}
		if got := e.FailureSays(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.e, got, c.want)
		}
	}
}

// A multipart boundary backends read differently hides which name the app
// reads: the request counts as shaped to hide it.
func TestAccountTwoBoundaries(t *testing.T) {
	body := "--b\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nm@x\r\n--b--\r\n"
	for _, ct := range []string{"multipart/form-data; xboundary=a; boundary=b", "multipart/form-data; boundary=a; boundary=b",
		"multipart/form-data; BOUNDARY=b; x=boundary", "multipart/form-data; boundary=b\xa0",
		"multipart/form-data; BOUNDARY=b; x=boundary; x=y"} {
		if names, ambiguous := Accounts([]byte(body), ct, "", "", "email"); !ambiguous || len(names) != 0 {
			t.Errorf("%q: %q %v", ct, names, ambiguous)
		}
	}
	if names, ambiguous := Accounts([]byte(body), "multipart/mixed; boundary=b", "", "", "email"); ambiguous || len(names) != 1 {
		t.Errorf("multipart/mixed: %q %v", names, ambiguous)
	}
}
