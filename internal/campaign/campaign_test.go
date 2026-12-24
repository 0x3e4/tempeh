package campaign

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

var t0 = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func tracker(at *time.Time) *Tracker {
	t := New()
	t.now = func() time.Time { return *at }
	return t
}

// ev is a decision: when, from whom, what was done, the rules it matched.
func ev(at time.Time, ip, path string, action engine.Action, matches ...engine.Match) *events.Event {
	e := &events.Event{}
	e.Request = engine.Request{ID: fmt.Sprint(ip, path, at.UnixNano()), Time: at, ClientIP: ip, Method: "GET", Host: "shop.example.com", Path: path, Status: 403}
	e.Request.TLS.JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	e.Request.Client.UAFamily = "curl"
	e.Decision = engine.Decision{Action: action, ShadowAction: action, Matches: matches}
	if action == engine.ActionAllow {
		e.Request.Status = 200
	}
	return e
}

func rule(id string, action engine.Action, tags ...string) engine.Match {
	return engine.Match{Rule: id, Source: "policy", Mode: engine.ModeEnforce, Action: action, Tags: tags, Phase: "request"}
}

type knows struct{ routes, ja4 map[string]bool }

func (k knows) Known(_, dim, v string) bool     { return dim == "ja4" && k.ja4[v] }
func (k knows) KnownRoute(_, route string) bool { return k.routes[route] }

// One actor's requests of one kind on one host are one attack; another
// kind is another; a request that is no attack is none.
func TestGrouping(t *testing.T) {
	now := t0
	tr := tracker(&now)
	for i := range 5 {
		tr.Observe(ev(t0.Add(time.Duration(i)*time.Second), fmt.Sprint("203.0.113.", i), "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), nil)
	}
	tr.Observe(ev(t0, "203.0.113.1", "/login", engine.ActionBlock, rule("login-many-accounts", engine.ActionBlock, "credentials")), nil)
	tr.Observe(ev(t0, "203.0.113.1", "/", engine.ActionAllow), nil) // a visitor's: no attack
	l := tr.List(Filter{All: true})
	if len(l.Open) != 2 {
		t.Fatalf("attacks %+v", l.Open)
	}
	var recon *View
	for i := range l.Open {
		if l.Open[i].Kind == Recon {
			recon = &l.Open[i]
		}
	}
	if recon == nil || recon.Requests != 5 || recon.Clients != 5 || recon.Actor.Kind != "ja4" || recon.Outcome["block"] != 5 || recon.Paths[0].Key != "/.env" {
		t.Fatalf("recon %+v", recon)
	}
	if !strings.Contains(recon.Summary, "5 clients with one TLS fingerprint probed shop.example.com for what is there (/.env), 5 requests: all stopped") {
		t.Errorf("summary %q", recon.Summary)
	}
	if len(recon.Series.Buckets) != 1 || recon.Series.Buckets[0][0] != 5 {
		t.Errorf("series %+v", recon.Series)
	}
}

// The strongest kind wins; a swarm is the actor before the fingerprint; a
// Sigma rule without a kind is an exploit; what matched no rule of a kind
// is automation.
func TestKinds(t *testing.T) {
	cases := []struct {
		e    *events.Event
		kind string
	}{
		{ev(t0, "a", "/x", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon"), rule("cve", engine.ActionBlock, "exploit")), Exploit},
		{ev(t0, "a", "/x", engine.ActionBlock, engine.Match{Rule: "s", Source: "sigma", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: 80}), Exploit},
		{ev(t0, "a", "/x", engine.ActionBlock, engine.Match{Rule: "s", Source: "sigma", Mode: engine.ModeEnforce, Action: engine.ActionScore, Tags: []string{"attack.reconnaissance"}}), Recon},
		{ev(t0, "a", "/x", engine.ActionBlock, rule("ua-tls-mismatch", engine.ActionScore)), Automation},
		{ev(t0, "a", "/x", engine.ActionLabyrinth, engine.Match{Rule: "labyrinth", Source: "labyrinth", Mode: engine.ModeEnforce, Action: engine.ActionLabyrinth}), Scraping},
	}
	for i, c := range cases {
		if k, _, ok := classify(c.e); !ok || k != c.kind {
			t.Errorf("%d: %s %v, want %s", i, k, ok, c.kind)
		}
	}
	e := ev(t0, "a", "/x", engine.ActionBlock)
	e.Request.Swarm.ID = "s-1"
	if a := actorOf(&e.Request); a.Kind != "swarm" {
		t.Errorf("actor %+v", a)
	}
	e.Request.Swarm.ID, e.Request.TLS.JA4, e.Request.Client.ASN = "", "", 24940
	if a := actorOf(&e.Request); a != (Actor{"network", "AS24940"}) {
		t.Errorf("actor %+v", a)
	}
}

// What got through counts, and why: a rule in shadow would have stopped
// it, a rule on the response matched, or the site answered an attack's
// request a rule saw. Through comes first.
func TestThrough(t *testing.T) {
	now := t0
	tr := tracker(&now)
	shadow := ev(t0, "198.51.100.1", "/admin", engine.ActionAllow, engine.Match{Rule: "x", Source: "policy", Mode: engine.ModeShadow, Action: engine.ActionBlock, Tags: []string{"recon"}})
	shadow.Decision.ShadowAction = engine.ActionBlock
	tr.Observe(shadow, nil)
	answered := ev(t0, "198.51.100.2", "/search", engine.ActionAllow, rule("sqli-hint", engine.ActionScore, "exploit"))
	answered.Request.TLS.JA4 = "other"
	tr.Observe(answered, nil)
	low := ev(t0, "198.51.100.3", "/", engine.ActionAllow, rule("ua-tls-mismatch", engine.ActionScore))
	tr.Observe(low, nil) // a low score let through, of no kind: no attack
	// A busy visitor over a rate rule, a probe a redirect answered, a
	// wrong admin password: none got past.
	for i, e := range []*events.Event{
		ev(t0, "198.51.100.4", "/", engine.ActionAllow, rule("high-request-rate", engine.ActionScore, "flood")),
		ev(t0, "198.51.100.5", "/wp-login.php", engine.ActionAllow, rule("wordpress-probe", engine.ActionScore, "recon")),
	} {
		if i == 1 {
			e.Request.Status = 301
		}
		e.Request.TLS.JA4 = fmt.Sprint("benign", i)
		tr.Observe(e, nil)
	}
	// A git client on the operator's own forge, which an allow rule lets
	// through though an exploit rule sees an attack in it: no attack.
	for i := range 30 {
		own := ev(t0.Add(time.Duration(i)*time.Second), "198.51.100.8", "/team/app.git/git-upload-pack", engine.ActionAllow,
			rule("odd-upload", engine.ActionBlock, "exploit"), rule("own-forge", engine.ActionAllow))
		own.Request.TLS.JA4 = "forge"
		own.Decision.Trusted, own.Decision.Matches[0].Overruled = "own-forge", true // as the engine decides it
		tr.Observe(own, nil)
	}
	if l := tr.List(Filter{All: true}); slices.ContainsFunc(l.Open, func(v View) bool { return strings.HasPrefix(v.Actor.Value, "forge") }) {
		t.Errorf("what an allow rule let through is an attack: %+v", l.Open)
	}
	// An exception took an exploit rule's match on a page the site
	// answered: nothing got past, and it is no attack.
	for i := range 30 {
		ex := ev(t0.Add(time.Duration(i)*time.Second), "198.51.100.10", "/team/app.git/info/refs", engine.ActionAllow, rule("keyword", engine.ActionScore, "exploit"))
		ex.Request.TLS.JA4 = "excepted"
		ex.Decision.Matches[0].Overruled, ex.Decision.Matches[0].Exception = true, "our git server"
		tr.Observe(ex, nil)
	}
	if l := tr.List(Filter{All: true}); slices.ContainsFunc(l.Open, func(v View) bool { return strings.HasPrefix(v.Actor.Value, "excepted") }) {
		t.Errorf("what an exception took is an attack: %+v", l.Open)
	}
	// A clearance lets a challenge through, and an operator's allow rule
	// it is not: logins tried past it still got past.
	cleared := ev(t0, "198.51.100.9", "/login", engine.ActionAllow, rule("login-burst", engine.ActionChallenge, "credentials"),
		engine.Match{Rule: "challenge.clearance", Source: "challenge", Mode: engine.ModeEnforce, Action: engine.ActionAllow, Phase: "request"})
	cleared.Request.TLS.JA4 = "cleared"
	tr.Observe(cleared, nil)
	if l := tr.List(Filter{All: true}); !slices.ContainsFunc(l.Open, func(v View) bool { return strings.HasPrefix(v.Actor.Value, "cleared") && v.GotThrough == 1 }) {
		t.Errorf("logins past a clearance did not get past: %+v", l.Open)
	}
	wrong := ev(t0, "198.51.100.6", "/admin", engine.ActionAllow)
	wrong.Request.Status, wrong.Request.TLS.JA4 = 401, "admin"
	wrong.ResponseMatches = []engine.Match{{Rule: "admin-auth-failures", Source: "policy", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: 10, Tags: []string{"credentials"}, Phase: "response"}}
	tr.Observe(wrong, nil)
	// A scraper a rule in shadow would have stopped: counted, no alarm.
	crawler := ev(t0, "198.51.100.7", "/post/1", engine.ActionAllow, engine.Match{Rule: "ai-training-crawlers", Source: "policy", Mode: engine.ModeShadow, Action: engine.ActionBlock, Tags: []string{"scraping"}})
	crawler.Decision.ShadowAction, crawler.Request.TLS.JA4 = engine.ActionBlock, "crawler"
	tr.Observe(crawler, nil)
	for _, v := range tr.List(Filter{All: true}).Open {
		if v.Host == "shop.example.com" && v.Kind == Scraping && (v.GotThrough != 0 || v.Outcome["allowed"] != 1) {
			t.Errorf("a scraper let through is no breach: %+v", v)
		}
		if strings.HasPrefix(v.Actor.Value, "benign") || v.Actor.Value == "admin -" || v.Actor.Value == "admin curl" {
			if v.GotThrough != 0 {
				t.Errorf("a false breach: %+v", v)
			}
		}
	}
	big := t0
	for i := range 50 {
		b := ev(big.Add(time.Duration(i)*time.Second), fmt.Sprint("192.0.2.", i), "/.git/config", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon"))
		b.Request.TLS.JA4 = "t13d_scanner"
		tr.Observe(b, nil)
	}
	l := tr.List(Filter{Kind: Recon})
	l2 := tr.List(Filter{Kind: Exploit})
	l.Open = append(l.Open, l2.Open...)
	sort.SliceStable(l.Open, func(i, j int) bool { return l.Open[i].Interest > l.Open[j].Interest })
	if len(l.Open) != 3 {
		t.Fatalf("%d attacks", len(l.Open))
	}
	if l.Open[0].GotThrough != 1 || l.Open[1].GotThrough != 1 || l.Open[2].Requests != 50 {
		t.Errorf("order: %+v", l.Open)
	}
	for _, v := range l.Open[:2] {
		if v.Through["shadow"]+v.Through["answered"] != 1 || v.Examples[0].Through == "" {
			t.Errorf("why through: %+v", v)
		}
	}
}

// The waiting room, and everyone being challenged for a while, stop every
// visitor: that is no attack by any of them. What the rules hold against one
// still is, also of a rule in shadow, and nothing of it got past.
func TestForEveryone(t *testing.T) {
	waits := engine.Match{Rule: "waiting-room", Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionChallenge}
	underAttack := engine.Match{Rule: "under-attack", Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionChallenge, Phase: "request"}
	shadow := engine.Match{Rule: "x", Source: "policy", Mode: engine.ModeShadow, Action: engine.ActionBlock, Tags: []string{"exploit"}}
	stop := func(status int, shadowAction engine.Action, ms ...engine.Match) *events.Event {
		e := ev(t0, "198.51.100.1", "/", engine.ActionChallenge, ms...)
		e.Decision.ShadowAction, e.Request.Status = shadowAction, status
		return e
	}
	for name, c := range map[string]struct {
		ev   *events.Event
		kind string // "": no attack
	}{
		"waits, on the page":                             {stop(200, engine.ActionAllow, waits), ""},
		"waits, told to come back":                       {stop(503, engine.ActionAllow, waits), ""},
		"waits, with a low score":                        {stop(200, engine.ActionAllow, rule("browser-headers-missing", engine.ActionScore), waits), ""},
		"challenged with everyone":                       {stop(403, engine.ActionAllow, underAttack), ""},
		"waits, a rule in shadow stops it":               {stop(200, engine.ActionBlock, shadow, waits), Exploit},
		"with everyone, and in shadow":                   {stop(403, engine.ActionBlock, shadow, underAttack), Exploit},
		"challenged by a rule":                           {stop(403, engine.ActionChallenge, rule("y", engine.ActionChallenge)), Automation},
		"a rule of the operator's own, of the same name": {stop(403, engine.ActionChallenge, rule("waiting-room", engine.ActionChallenge)), Automation},
	} {
		kind, through, ok := classify(c.ev)
		if ok != (c.kind != "") || kind != c.kind || through != "" {
			t.Errorf("%s: %q through %q attack %v, want %q", name, kind, through, ok, c.kind)
		}
	}
}

// What is new: a path no attack used and visitors do not use, a TLS
// fingerprint the host never saw, a rule's first hit; nothing before the
// tracker watched a day.
func TestNovel(t *testing.T) {
	now := t0
	tr := tracker(&now)
	k := knows{routes: map[string]bool{"/login": true}, ja4: map[string]bool{}}
	tr.Observe(ev(t0, "203.0.113.1", "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), k)
	day := t0.Add(25 * time.Hour)
	now = day
	e := ev(day, "203.0.113.9", "/cgi-bin/new.cgi", engine.ActionBlock, rule("fresh-rule", engine.ActionBlock, "exploit"))
	e.Request.TLS.JA4 = "t13d_new"
	tr.Observe(e, k)
	tr.Observe(ev(day, "203.0.113.8", "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), k)
	tr.Observe(ev(day, "203.0.113.7", "/login", engine.ActionBlock, rule("login-x", engine.ActionBlock, "credentials")), k)
	l := tr.List(Filter{All: true})
	got := map[string][]Novelty{}
	for _, v := range l.Open {
		got[v.Kind] = v.Novel
	}
	if n := got[Exploit]; len(n) != 3 {
		t.Errorf("exploit: %+v", n)
	}
	if n := got[Recon]; len(n) != 0 {
		t.Errorf("before a day, or used before: %+v", n)
	}
	if n := got[Credentials]; len(n) != 1 || n[0].Kind != "rule" { // /login is a visitors' route
		t.Errorf("credentials: %+v", n)
	}
}

// An attack quiet for half an hour has ended; one that never mattered is
// let go; a ban joins the actor's attack under way.
func TestEnd(t *testing.T) {
	now := t0
	tr := tracker(&now)
	tr.Observe(ev(t0, "203.0.113.1", "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), nil)
	banned := ev(t0.Add(time.Second), "203.0.113.1", "/", engine.ActionBlock)
	banned.Ban = "b1"
	tr.Observe(banned, nil)
	if l := tr.List(Filter{All: true}); len(l.Open) != 1 || l.Open[0].Outcome["banned"] != 1 || l.Open[0].Kind != Recon {
		t.Fatalf("%+v", l.Open)
	}
	for i := range 25 {
		tr.Observe(ev(t0.Add(time.Duration(i)*time.Second), "198.51.100.1", "/x", engine.ActionBlock, rule("flood", engine.ActionBlock, "flood")), nil)
	}
	now = t0.Add(31 * time.Minute)
	tr.Tick()
	l := tr.List(Filter{All: true})
	if len(l.Open) != 0 || len(l.Ended) != 1 || l.Ended[0].Kind != Flood || l.Ended[0].End.IsZero() {
		t.Fatalf("ended %+v open %+v", l.Ended, l.Open)
	}
	if _, ok := tr.Get(l.Ended[0].ID); !ok {
		t.Error("an ended attack not found")
	}
	now = t0.Add(8 * 24 * time.Hour)
	tr.Tick()
	if l := tr.List(Filter{All: true}); len(l.Ended) != 0 {
		t.Error("kept past a week")
	}
}

// The same actor's other attacks on the host come with one attack: recon,
// then an exploit.
func TestRelated(t *testing.T) {
	now := t0
	tr := tracker(&now)
	tr.Observe(ev(t0, "203.0.113.1", "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), nil)
	tr.Observe(ev(t0.Add(time.Minute), "203.0.113.1", "/cgi-bin/x", engine.ActionBlock, rule("cve", engine.ActionBlock, "exploit")), nil)
	var id string
	for _, v := range tr.List(Filter{All: true}).Open {
		if v.Kind == Exploit {
			id = v.ID
		}
	}
	v, ok := tr.Get(id)
	if !ok || len(v.Related) != 1 || v.Related[0].Kind != Recon {
		t.Errorf("%+v", v.Related)
	}
}

// The timeline doubles its step rather than grow past its bound.
func TestSeries(t *testing.T) {
	s := Series{From: t0, Step: 60}
	for i := range 2 * maxBuckets {
		s.add(t0.Add(time.Duration(i)*time.Minute), "block")
	}
	s.add(t0, "allowed")
	if s.Step != 120 || len(s.Buckets) != maxBuckets || s.Buckets[0] != [3]uint32{2, 0, 1} {
		t.Errorf("step %d, %d buckets, first %v", s.Step, len(s.Buckets), s.Buckets[0])
	}
}

// Kept and restored, the tracker counts on; a restart's replay is left
// out; the newer of two kept wins.
func TestRestore(t *testing.T) {
	now := t0
	a := tracker(&now)
	first := ev(t0, "203.0.113.1", "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon"))
	a.Observe(first, nil)
	data, err := a.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	b := tracker(&now)
	if err := b.Restore(data); err != nil {
		t.Fatal(err)
	}
	b.Observe(first, nil) // the replay
	b.Observe(ev(t0.Add(time.Second), "203.0.113.1", "/.git/", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), nil)
	l := b.List(Filter{All: true})
	if len(l.Open) != 1 || l.Open[0].Requests != 2 || l.Open[0].Clients != 1 {
		t.Fatalf("%+v", l.Open)
	}
	if err := b.Restore(data); err != nil || b.List(Filter{All: true}).Open[0].Requests != 2 {
		t.Error("an older snapshot replaced it")
	}
	for _, bad := range [][]byte{nil, []byte("x")} {
		if err := New().Restore(bad); err == nil {
			t.Errorf("%q restored", bad)
		}
	}
}

// A list is narrowed by host and kind and, unless asked for all, holds
// only what is notable.
func TestFilter(t *testing.T) {
	now := t0
	tr := tracker(&now)
	tr.Observe(ev(t0, "203.0.113.1", "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), nil)
	if l := tr.List(Filter{}); len(l.Open) != 0 {
		t.Error("a single request is notable")
	}
	if l := tr.List(Filter{All: true, Kind: Exploit}); len(l.Open) != 0 {
		t.Error("kind")
	}
	if l := tr.List(Filter{All: true, Host: "other.example.com"}); len(l.Open) != 0 {
		t.Error("host")
	}
}

// A replay of old decisions at the start gathers them as they came: an
// attack ends by the decisions' own time, not by the clock.
func TestReplay(t *testing.T) {
	now := t0.Add(5 * 24 * time.Hour)
	tr := tracker(&now)
	for i := range 40 {
		tr.Observe(ev(t0.Add(time.Duration(i)*time.Minute), "203.0.113.1", "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), nil)
	}
	// Then a pause longer than quiet, and another.
	tr.Observe(ev(t0.Add(3*time.Hour), "203.0.113.1", "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), nil)
	l := tr.List(Filter{All: true})
	if len(l.Ended) != 1 || l.Ended[0].Requests != 40 {
		t.Fatalf("replayed: %d ended, %+v", len(l.Ended), l.Ended)
	}
}

// Past the clients counted one by one, the count is estimated: each new
// address once, not each request.
func TestClientEstimate(t *testing.T) {
	now := t0
	tr := tracker(&now)
	for round := range 3 {
		for i := range 1000 {
			tr.Observe(ev(t0.Add(time.Duration(round*1000+i)*time.Millisecond), fmt.Sprintf("10.%d.%d.1", i/250, i%250), "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), nil)
		}
	}
	v := tr.List(Filter{All: true}).Open[0]
	if v.Requests != 3000 || v.Clients < 900 || v.Clients > 1100 {
		t.Errorf("%d requests, %d clients", v.Requests, v.Clients)
	}
}

// One attack sending many paths fills its own list, not what all attacks
// used: a later attack's new path is still new.
func TestSeenBounded(t *testing.T) {
	now := t0
	tr := tracker(&now)
	for i := range 2000 {
		tr.Observe(ev(t0, "203.0.113.1", fmt.Sprintf("/x%d/y", i), engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon")), nil)
	}
	if len(tr.seen) > maxTop+2 {
		t.Errorf("seen holds %d", len(tr.seen))
	}
	day := t0.Add(25 * time.Hour)
	now = day
	e := ev(day, "203.0.113.2", "/brand/new", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon"))
	e.Request.TLS.JA4 = "other"
	tr.Observe(e, nil)
	for _, v := range tr.List(Filter{All: true}).Open {
		if v.Actor.Value == "other curl" && (len(v.Novel) == 0 || v.Novel[0].Value != "/brand/new") {
			t.Errorf("new path not new: %+v", v.Novel)
		}
	}
}

// An attack is found by the id another worker gave it, which saw it start
// a little later.
func TestIDAcrossWorkers(t *testing.T) {
	now := t0
	a, b := tracker(&now), tracker(&now)
	first := ev(t0, "203.0.113.1", "/.env", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon"))
	later := ev(t0.Add(3*time.Minute), "203.0.113.1", "/.git/", engine.ActionBlock, rule("sensitive-files", engine.ActionBlock, "recon"))
	a.Observe(first, nil)
	a.Observe(later, nil)
	b.Observe(later, nil) // b saw the start late
	idB := b.List(Filter{All: true}).Open[0].ID
	if _, ok := a.Get(idB); !ok {
		t.Errorf("a does not find b's id %s", idB)
	}
	b.Observe(first, nil) // and then the first: the same id as a's
	if ida := a.List(Filter{All: true}).Open[0].ID; b.List(Filter{All: true}).Open[0].ID != ida {
		t.Errorf("ids differ")
	}
}

// Asking tempeh to pass requests on, as a proxy, is one attack of the
// actor's whichever sites it wanted: no host of tempeh's, the sites in
// place of its paths, said so.
func TestRelayAttack(t *testing.T) {
	now := t0
	tr := tracker(&now)
	for i, target := range []string{"bank.example", "pay.example", "bank.example"} {
		e := ev(t0.Add(time.Duration(i)*time.Second), "198.51.100.20", "/login", engine.ActionBlock,
			engine.Match{Rule: "relay", Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Phase: "request", Tags: []string{"relay"}})
		e.Request.Host, e.Request.TLS.JA4 = target, "relayer"
		tr.Observe(e, nil)
	}
	l := tr.List(Filter{All: true, Kind: Relay})
	if len(l.Open) != 1 {
		t.Fatalf("%d attacks: %+v", len(l.Open), l.Open)
	}
	a := l.Open[0]
	if a.Host != "" || a.Requests != 3 || len(a.Paths) != 2 || a.Paths[0].Key != "bank.example" || len(a.Novel) != 0 {
		t.Errorf("%+v", a)
	}
	if !strings.Contains(a.Summary, "tried to reach other sites through tempeh (bank.example, pay.example)") {
		t.Errorf("summary: %s", a.Summary)
	}
	// Read back from the event log, the match has no tag: still a relay.
	back := ev(t0.Add(time.Minute), "198.51.100.21", "/", engine.ActionBlock,
		engine.Match{Rule: "relay", Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Phase: "request"})
	back.Request.Host, back.Request.TLS.JA4 = "bank.example", "relayer2"
	tr.Observe(back, nil)
	if l := tr.List(Filter{All: true, Kind: Relay}); len(l.Open) != 2 {
		t.Errorf("read back: %d relay attacks", len(l.Open))
	}
}

// Requests that carry an agent framework's step numbers are one run's,
// whatever address they come from, while the numbers stay close; far
// apart, of another framework, or after a long pause, another run's.
func TestAgentRun(t *testing.T) {
	now := t0
	tr := tracker(&now)
	send := func(at time.Time, ip, ua string) {
		e := ev(at, ip, "/.env", engine.ActionBlock, rule("agentic-intent-id", engine.ActionBlock, "exploit"))
		e.Request.Headers = map[string]string{"user-agent": ua}
		e.Request.TLS.JA4 = "t13d_" + ip // another fingerprint each: residential proxies
		tr.Observe(e, nil)
	}
	for i := range 5 {
		send(t0.Add(time.Duration(i)*time.Second), fmt.Sprintf("203.0.113.%d", i+1), fmt.Sprintf("artex-verify-i%d", 8924-i))
	}
	send(t0.Add(10*time.Second), "203.0.113.9", "pentest-i804759")       // another framework
	send(t0.Add(11*time.Second), "203.0.113.10", "artex-verify-i500000") // another installation
	runs := map[string]View{}
	for _, v := range tr.List(Filter{All: true}).Open {
		if v.Actor.Kind == "agent" {
			runs[v.Actor.Value] = v
		}
	}
	if len(runs) != 3 {
		t.Fatalf("%d runs: %v", len(runs), runs)
	}
	r := runs["artex i8924"]
	if r.Requests != 5 || r.Clients != 5 || r.Steps == nil || r.Steps.First != 8920 || r.Steps.Last != 8924 {
		t.Fatalf("the run: %+v", r)
	}
	if !strings.Contains(r.Summary, "an agent run of artex (steps i8920 to i8924) from 5 clients") {
		t.Errorf("summary: %s", r.Summary)
	}
	// Close steps, three hours on: a run of its own.
	send(t0.Add(3*time.Hour), "203.0.113.20", "artex-verify-i8930")
	if l := tr.List(Filter{All: true}); !slices.ContainsFunc(append(l.Open, l.Ended...), func(v View) bool { return v.Actor.Value == "artex i8930" }) {
		t.Error("a step after a long pause joined the old run")
	}
	// A bare canary is an agent's too.
	if in, ok := IntentOf(&engine.Request{Path: "/register", Query: "user=i3694canary"}); !ok || in.Family != "agent" || in.Step != 3694 {
		t.Errorf("canary: %+v %v", in, ok)
	}
	if _, ok := IntentOf(&engine.Request{Path: "/docs/pentest-i18n-guide"}); ok {
		t.Error("i18n is no step")
	}
}

// Probes the site answered 404, that a rule on the answer saw, are an
// attack of that rule's kind; nothing got past.
func TestProbedNothingFound(t *testing.T) {
	now := t0
	tr := tracker(&now)
	for i, p := range []string{"/v1/models", "/api/tags", "/mcp", "/console/api/setup"} {
		e := ev(t0.Add(time.Duration(i)*time.Second), "198.51.100.30", p, engine.ActionAllow)
		e.Request.Status, e.Request.TLS.JA4 = 404, "prober"
		e.ResponseMatches = []engine.Match{{Rule: "ai-service-probe", Source: "policy", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: 20,
			Tags: []string{"recon", "agentic"}, Phase: "response"}}
		tr.Observe(e, nil)
	}
	l := tr.List(Filter{All: true, Kind: Recon})
	if len(l.Open) != 1 || l.Open[0].Requests != 4 || l.Open[0].GotThrough != 0 || l.Open[0].Outcome["allowed"] != 4 {
		t.Fatalf("%+v", l.Open)
	}
}

// TestIntentOfBounded: IntentOf runs for every attack event and every one a
// reader looks at, so text without a framework's word skips the expression,
// and only the first 2 KB of each part are read.
func TestIntentOfBounded(t *testing.T) {
	r := &engine.Request{Path: "/" + strings.Repeat("a", 8<<10), Query: "q=" + strings.Repeat("b", 8<<10),
		Headers: map[string]string{"user-agent": strings.Repeat("Mozilla ", 1<<10)}}
	if _, ok := IntentOf(r); ok {
		t.Error("an intent in filler")
	}
	r.Headers["user-agent"] = "artex-verify-i8920"
	if in, ok := IntentOf(r); !ok || in.Family != "artex" || in.Step != 8920 {
		t.Errorf("up front: %+v %v", in, ok)
	}
	r.Headers["user-agent"] = strings.Repeat("x", 3<<10) + " artex-verify-i8920"
	if _, ok := IntentOf(r); ok {
		t.Error("an intent past 2 KB was read")
	}
}
