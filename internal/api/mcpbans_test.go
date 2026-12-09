package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/learn"
	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/swarm"
)

// An operator's client proposes a ban wider than tempeh_ban makes: a
// network up to a /16 or /32 on the internet, or a fingerprint no visitor
// brings; never a swarm. It is made when the operator confirms it, and is
// then theirs: no MCP client lifts it.
func TestMCPProposeBan(t *testing.T) {
	e := setupMCPWith(t, proposeYAML+"trusted_proxies: [9.9.9.0/24]\n")
	e.a.Edge.Swarms = swarm.NewTracker(100, time.Hour)
	minute := time.Now() // a minute that does not end during the test
	e.a.Edge.Swarms.SetClock(func() time.Time { return minute })
	// Requests of the last minute: a crawl, and one person each among a
	// hundred crawling requests of the same fingerprint, who came back or
	// passed a challenge.
	crawl := func(id, ja4 string, person swarm.Sample) {
		for i := range 99 {
			e.a.Edge.Swarms.Observe("shop.example.com", id, swarm.Sample{Client: netip.AddrFrom4([4]byte{8, 8, 1, byte(i)}),
				URI: fmt.Sprintf("/p/%d", i), JA4: ja4})
		}
		if person.Client.IsValid() {
			person.URI, person.JA4 = "/", ja4
			e.a.Edge.Swarms.Observe("shop.example.com", id, person)
		}
	}
	crawl("0123456789ab", "t13d0310h1_aaaaaaaaaaaa_bbbbbbbbbbbb", swarm.Sample{})
	crawl("fedcbafedcba", "t13d0311h2_cccccccccccc_dddddddddddd", swarm.Sample{Client: netip.MustParseAddr("8.8.9.9"), Returning: true})
	crawl("333333333333", "t13d0312h2_eeeeeeeeeeee_ffffffffffff", swarm.Sample{Client: netip.MustParseAddr("8.8.9.9"), Cleared: true})
	_, access, _ := e.signInTicked("ada", "ops", "tempeh:read tempeh:operate tempeh:propose", "propose", "operate")
	ban := func(kind, value, extra string) string {
		return `{"kind":"` + kind + `","value":"` + value + `","duration":"7d","reason":"the scraper"` + extra + `}`
	}
	propose := func(args string) (string, state.MCPProposal) {
		t.Helper()
		text, sc, isErr := e.callTool(access, "tempeh_propose_ban", args)
		if isErr {
			t.Fatalf("%s: %s", args, text)
		}
		id, _ := sc["untrusted"].(map[string]any)["proposal"].(string)
		pr, _ := e.a.MCP.Proposal(id)
		return id, pr
	}

	wide, pr := propose(ban("cidr", "8.8.0.0/16", ""))
	if pr.Target != "cidr:8.8.0.0/16" || pr.Value != "7d" || pr.Base != ruleNew {
		t.Fatalf("kept: %+v", pr)
	}
	// As tempeh writes them; then rejected (a client keeps 5 open).
	for in, want := range map[string]string{"::ffff:8.9.0.0/112": "cidr:8.9.0.0/16", "2001:4860:1::/32": "cidr:2001:4860::/32"} {
		id, pr := propose(ban("cidr", in, ""))
		if pr.Target != want {
			t.Fatalf("%s: %+v", in, pr)
		}
		if code, page := e.decide(id, "reject", "ada", "ops", fromPage); code != 200 {
			t.Fatalf("reject: %d %s", code, page)
		}
	}
	for _, bad := range []struct{ args, why string }{
		{ban("cidr", "8.8.8.0/24", ""), "tempeh_ban bans itself"},
		{ban("cidr", "8.0.0.0/15", ""), "at most an IPv4 /16"},
		{ban("cidr", "2001:4860::/31", ""), "or an IPv6 /32"},
		{ban("cidr", "198.51.0.0/16", ""), "198.51.100.0/24"},
		{ban("cidr", "10.0.0.0/16", ""), "private"},
		{ban("cidr", "9.9.0.0/16", ""), "overlaps 9.9.9.0/24"},
		{ban("ip", "8.8.8.8", ""), "kind:"},
		{strings.Replace(ban("cidr", "8.7.0.0/16", ""), "7d", "8d", 1), "between 1m and 7d"},
		{strings.Replace(ban("cidr", "8.7.0.0/16", ""), "7d", "0m", 1), "duration"},
		{ban("ja4", "t13d1516h2_8daaf6152771_02713d6af862", ""), "learns nothing"},
		{ban("ja4", "not-a-fingerprint", ""), "ja4: a fingerprint"},
		{ban("swarm", "0123456789ab", ""), "kind: one of cidr, ja4"},
	} {
		if text, _, isErr := e.callTool(access, "tempeh_propose_ban", bad.args); !isErr || !strings.Contains(text, bad.why) {
			t.Fatalf("%s: %s", bad.args, text)
		}
	}

	// A fingerprint: never one visitors bring, nor before tempeh could
	// know whether they do.
	l := learn.New(learn.Config{})
	start := time.Now().Add(-3 * time.Hour)
	var clock atomic.Int64
	clock.Store(start.UnixNano())
	l.SetClock(func() time.Time { return time.Unix(0, clock.Load()) })
	e.a.Edge.Learn = l
	people, rare := "t13d1516h2_8daaf6152771_e5627efa2ab1", "t13d0313h2_abababababab_cdcdcdcdcdcd"
	good := func(at time.Time, ja4 string) {
		l.Add(learn.Sample{Time: at, Host: "shop.example.com", Route: "/", Status: 200,
			Allowed: true, Client: "ip-a", Country: "AT", Network: "AS8447", JA4: ja4, UAFamily: "chrome"})
	}
	for h := range 3 {
		at := start.Add(time.Duration(h) * time.Hour)
		clock.Store(at.UnixNano())
		good(at, people)
		if text, _, isErr := e.callTool(access, "tempeh_propose_ban", ban("ja4", "t13d0310h1_aaaaaaaaaaaa_bbbbbbbbbbbb", "")); !isErr || !strings.Contains(text, "less than 3 hours") {
			t.Fatalf("learned %dh: %s", h, text)
		}
	}
	clock.Store(start.Add(3 * time.Hour).UnixNano())
	good(start.Add(3*time.Hour), rare) // one hour only: not known, but seen
	for ja4, why := range map[string]string{
		people:                                 "visitors brought it lately",
		rare:                                   "visitors brought it lately",
		"t13d0311h2_cccccccccccc_dddddddddddd": "came back with tempeh's visitor cookie or a passed challenge", // one in a hundred
		"t13d0312h2_eeeeeeeeeeee_ffffffffffff": "came back with tempeh's visitor cookie or a passed challenge",
	} {
		if text, _, isErr := e.callTool(access, "tempeh_propose_ban", ban("ja4", ja4, "")); !isErr || !strings.Contains(text, why) {
			t.Fatalf("%s: %s", ja4, text)
		}
	}
	fp, pr := propose(ban("ja4", "T13D0310H1_AAAAAAAAAAAA_BBBBBBBBBBBB", ""))
	if pr.Target != "ja4:t13d0310h1_aaaaaaaaaaaa_bbbbbbbbbbbb" {
		t.Fatalf("ja4: %+v", pr)
	}
	// Brought by a visitor before it is confirmed: not made.
	good(start.Add(3*time.Hour), "t13d0310h1_aaaaaaaaaaaa_bbbbbbbbbbbb")
	if code, page := e.decide(fp, "confirm", "ada", "ops", fromPage); code != 409 || !strings.Contains(page, "visitors brought it lately") {
		t.Fatalf("confirmed once visitors brought it: %d %s", code, page)
	}
	mw := &memWriter{h: http.Header{}}
	proposalKinds["ban"].apply(e.a, mw, httptest.NewRequest("POST", "/api/mcp/proposals/"+fp+"/confirm", nil), pr)
	if mw.code != 409 || !strings.Contains(mw.buf.String(), "visitors brought it lately") {
		t.Fatalf("applied once visitors brought it: %d %s", mw.code, mw.buf.String())
	}

	// Confirmed: the operator's ban, for the time proposed.
	if code, page := e.decide(wide, "confirm", "ada", "ops", fromPage); code != 200 {
		t.Fatalf("confirm: %d %s", code, page)
	}
	var made *state.Ban
	for _, b := range e.a.Edge.Bans.List() {
		if b.Kind == "cidr" && b.Value == "8.8.0.0/16" {
			made = &b
		}
	}
	if made == nil || !strings.HasPrefix(made.Reason, "confirmed proposal "+wide+": the scraper") ||
		time.Until(made.Expires) < 7*24*time.Hour-time.Minute || time.Until(made.Expires) > 7*24*time.Hour {
		t.Fatalf("made: %+v", made)
	}
	if text, _, isErr := e.callTool(access, "tempeh_unban", `{"ban_id":"`+made.ID+`"}`); !isErr || !strings.Contains(text, "made by a person") {
		t.Fatalf("lifted by the client: %s", text)
	}
	if text, _, isErr := e.callTool(access, "tempeh_propose_ban", ban("cidr", "8.8.0.0/16", "")); !isErr || !strings.Contains(text, "banned already") {
		t.Fatalf("again: %s", text)
	}

	// Banned meanwhile by hand: not made twice.
	again, _ := propose(ban("cidr", "8.10.0.0/16", ""))
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"cidr","value":"8.10.0.0/16","ttl":"1h","reason":"by hand"}`), nil); code != 201 {
		t.Fatalf("by hand: %d", code)
	}
	if code, page := e.decide(again, "confirm", "ada", "ops", fromPage); code != 409 {
		t.Fatalf("over a ban made since: %d %s", code, page)
	}
	// And right before it is made, past the checks of the confirmation.
	pr, _ = e.a.MCP.Proposal(again)
	pr.Base = ruleNew
	mw = &memWriter{h: http.Header{}}
	proposalKinds["ban"].apply(e.a, mw, httptest.NewRequest("POST", "/api/mcp/proposals/"+again+"/confirm", nil), pr)
	if mw.code != 409 || !strings.Contains(mw.buf.String(), "banned since") {
		t.Fatalf("applied over a ban made since: %d %s", mw.code, mw.buf.String())
	}

	// Confirmed from inside the network: not made.
	_, inside := propose(ban("cidr", "8.12.0.0/16", ""))
	r := httptest.NewRequest("POST", "/api/mcp/proposals/"+inside.ID+"/confirm", nil)
	r.RemoteAddr = "8.12.3.3:1234"
	mw = &memWriter{h: http.Header{}}
	proposalKinds["ban"].apply(e.a, mw, r, inside)
	if mw.code != 409 || !strings.Contains(mw.buf.String(), "8.12.3.3") {
		t.Fatalf("confirmed from inside it: %d %s", mw.code, mw.buf.String())
	}
}

// A network is never proposed or made where it holds where the person
// allowed the client from, the caller, or whoever confirms it; nor any
// network where that place cannot be told.
func TestBanReaches(t *testing.T) {
	e := setupMCPWith(t, proposeYAML)
	wide := "8.8.0.0/16"
	if err := e.a.banReaches(state.MCPGrant{ConsentAddr: "1.1.1.1"}, "cidr", wide, netip.MustParseAddr("9.9.9.9")); err != nil {
		t.Fatalf("clear of them: %v", err)
	}
	p, err := privacy.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	e.a.Edge.Privacy = p
	pseudonym := e.a.consentAddr(netip.MustParseAddr("1.1.1.1"))
	e.a.Edge.Privacy = nil
	for why, c := range map[string]struct {
		g    state.MCPGrant
		at   netip.Addr
		says string
	}{
		"the person's place": {state.MCPGrant{ConsentAddr: "8.8.4.4"}, netip.Addr{}, "where the person who allowed"},
		"the caller":         {state.MCPGrant{ConsentAddr: "1.1.1.1"}, netip.MustParseAddr("8.8.200.1"), "holds 8.8.200.1"},
		"a pseudonym":        {state.MCPGrant{ConsentAddr: pseudonym}, netip.Addr{}, "pseudonymized"},
		"no place kept":      {state.MCPGrant{}, netip.Addr{}, "kept no address"},
	} {
		if err := e.a.banReaches(c.g, "cidr", wide, c.at); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", why, err)
		}
	}
	if err := e.a.banReaches(state.MCPGrant{}, "ja4", "t13d0310h1_aaaaaaaaaaaa_bbbbbbbbbbbb"); err != nil {
		t.Errorf("a fingerprint holds no address: %v", err)
	}
}

// A ban's reason tells who made it, and so who may lift it: a person's
// never reads as an MCP client's or as tempeh's own for a reputation.
func TestBanReasonsKept(t *testing.T) {
	e := setupMCPWith(t, proposeYAML)
	for _, reason := range []string{"MCP: from a person", "repeat offender: by hand"} {
		body := []byte(`{"kind":"ip","value":"8.8.8.8","ttl":"1h","reason":"` + reason + `"}`)
		if code := e.call("POST", "/v1/bans", "admin", body, nil); code != 400 {
			t.Errorf("%q: %d", reason, code)
		}
	}
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"ip","value":"8.8.8.8","ttl":"1h","reason":"says MCP: inside"}`), nil); code != 201 {
		t.Errorf("a reason that only holds it: %d", code)
	}
	if len(e.a.Edge.Bans.List()) != 1 {
		t.Fatalf("bans: %+v", e.a.Edge.Bans.List())
	}
}
