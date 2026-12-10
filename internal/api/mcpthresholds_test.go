package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// An admin's client proposes lower thresholds, for every host or one;
// they are written when the admin confirms them, as on the thresholds
// page. None goes up or is turned off, against what decides those hosts
// now, and nothing is written over thresholds that changed since.
func TestMCPProposeThresholds(t *testing.T) {
	e, _ := newRuleEnv(t, false)
	path := withConfigFile(t, e.env)
	put := func(body string) {
		t.Helper()
		if code := e.call("PUT", "/v1/thresholds", "admin", []byte(body), nil); code != 200 {
			t.Fatalf("PUT %s: %d", body, code)
		}
	}
	put(`{"challenge":30,"tarpit":50,"block":80}`)
	put(`{"host":"*.example.org","challenge":10,"tarpit":20,"block":40}`)

	_, opAccess, _ := e.signInTicked("ada", "ops", "tempeh:read tempeh:propose", "propose")
	if text, _, isErr := e.callTool(opAccess, "tempeh_propose_thresholds", `{"challenge":20,"tarpit":40,"block":70,"reason":"x"}`); !isErr ||
		!strings.Contains(text, "admin role") {
		t.Fatalf("an operator's client: %s", text)
	}
	if text, _, isErr := e.callTool(opAccess, "tempeh_thresholds", `{}`); isErr || !strings.Contains(text, `*.example.org`) {
		t.Fatalf("reading them: %s", text)
	}

	_, access, _ := e.signInTicked("carol", "admins", "tempeh:read tempeh:propose", "propose")
	propose := func(args string) (string, string, bool) {
		t.Helper()
		text, sc, isErr := e.callTool(access, "tempeh_propose_thresholds", args)
		id := ""
		if u, ok := sc["untrusted"].(map[string]any); ok {
			id, _ = u["proposal"].(string)
		}
		return text, id, isErr
	}
	text, all, isErr := propose(`{"challenge":20,"tarpit":50,"block":70,"reason":"a wave of scrapers"}`)
	if isErr {
		t.Fatalf("propose: %s", text)
	}
	if pr, _ := e.a.MCP.Proposal(all); pr.Target != "thresholds" || pr.Base != "challenge 30, tarpit 50, block 80" || pr.Value != "challenge 20, tarpit 50, block 70" {
		t.Fatalf("kept: %+v", pr)
	}
	fileHas(t, path, "block: 80")

	for _, bad := range []struct{ args, why string }{
		{`{"challenge":30,"tarpit":50,"block":90,"reason":"x"}`, "only lowers"},
		{`{"challenge":0,"tarpit":50,"block":80,"reason":"x"}`, "never turns one off"},
		{`{"challenge":30,"tarpit":0,"block":80,"reason":"x"}`, "tarpit stays 50"},
		// With tarpit.then forward, a request challenged before would be
		// let through after the wait.
		{`{"challenge":30,"tarpit":40,"block":80,"reason":"x"}`, "tarpit stays 50"},
		{`{"challenge":50,"tarpit":40,"block":70,"reason":"x"}`, "below tarpit"},
		{`{"challenge":30,"tarpit":50,"block":0,"reason":"x"}`, "at least 1"},
		{`{"challenge":30,"tarpit":50,"block":80,"reason":"x"}`, "already"},
		{`{"host":"*","challenge":20,"tarpit":40,"block":70,"reason":"x"}`, "host:"},
		// Under *.example.org, its entry decides: block 40 there now.
		{`{"host":"shop.example.org","challenge":10,"tarpit":20,"block":50,"reason":"x"}`, "block 40 now"},
		{`{"host":"*.a.example.org","challenge":10,"tarpit":20,"block":45,"reason":"x"}`, "block 40 now"},
		// What decides the host now, again: nothing it would change.
		{`{"host":"www.example.net","challenge":30,"tarpit":50,"block":80,"reason":"x"}`, "already"},
	} {
		if text, _, isErr := propose(bad.args); !isErr || !strings.Contains(text, bad.why) {
			t.Fatalf("%s: %s", bad.args, text)
		}
	}
	// A host without an entry of its own, under every host's thresholds.
	text, shop, isErr := propose(`{"host":"Shop.Example.com","challenge":20,"tarpit":50,"block":60,"reason":"its login is hammered"}`)
	if isErr {
		t.Fatalf("a host's: %s", text)
	}
	if pr, _ := e.a.MCP.Proposal(shop); pr.Target != "thresholds.hosts.shop.example.com" || pr.Base != "none of its own" {
		t.Fatalf("kept: %+v", pr)
	}

	if code, page := e.decide(all, "confirm", "carol", "admins", fromPage); code != 200 {
		t.Fatalf("confirm: %d %s", code, page)
	}
	fileHas(t, path, "block: 70")
	fileLacks(t, path, "    thresholds:\n") // no host of that name
	if th := e.a.Edge.Engine.Rules().For("www.example.com"); th.Block != 70 || th.Tarpit != 50 || th.Challenge != 20 {
		t.Fatalf("the rules run with %+v", th)
	}
	// Still stricter than every host's, now lower: it is checked again.
	if code, page := e.decide(shop, "confirm", "carol", "admins", fromPage); code != 200 {
		t.Fatalf("confirm the host's: %d %s", code, page)
	}
	if th := e.a.Edge.Engine.Rules().For("shop.example.com"); th.Block != 60 {
		t.Fatalf("the shop runs with %+v", th)
	}

	// Changed since: nothing is written over it.
	_, blog, _ := propose(`{"host":"blog.example.net","challenge":20,"tarpit":50,"block":60,"reason":"x"}`)
	put(`{"host":"blog.example.net","challenge":25,"tarpit":45,"block":65}`)
	if code, page := e.decide(blog, "confirm", "carol", "admins", fromPage); code != 409 || !strings.Contains(page, "(none of its own then, challenge 25, tarpit 45, block 65 now)") {
		t.Fatalf("confirm after it changed: %d %s", code, page)
	}
	// And once more just before it writes, past the checks of the
	// confirmation.
	pr, _ := e.a.MCP.Proposal(blog)
	mw := &memWriter{h: http.Header{}}
	proposalKinds["thresholds"].apply(e.a, mw, httptest.NewRequest("POST", "/api/mcp/proposals/"+blog+"/confirm", nil), pr)
	if mw.code != 409 {
		t.Fatalf("applied over changed thresholds: %d %s", mw.code, mw.buf.String())
	}
	if th := e.a.Edge.Engine.Rules().For("blog.example.net"); th.Block != 65 {
		t.Fatalf("overwritten: %+v", th)
	}
	// A target as only a forged proposal holds it: written otherwise than
	// tempeh keeps it, it would miss the entry it changes.
	for _, target := range []string{"thresholds.hosts.Blog.Example.net", "thresholds.hosts.", "thresholds.hosts.*", "Thresholds"} {
		if proposalKinds["thresholds"].valid(e.a, target, "challenge 1, tarpit 2, block 3") == nil {
			t.Fatalf("%q passed", target)
		}
	}
	// Proposed while stricter, confirmed when no longer: every host's went
	// lower meanwhile, and the host's would now raise its thresholds.
	_, net, _ := propose(`{"host":"news.example.net","challenge":20,"tarpit":50,"block":65,"reason":"x"}`)
	put(`{"challenge":20,"tarpit":50,"block":60}`)
	if code, page := e.decide(net, "confirm", "carol", "admins", fromPage); code != 409 || !strings.Contains(page, "only lowers") {
		t.Fatalf("confirm when it is no longer stricter: %d %s", code, page)
	}
	// And so just before it writes, past the checks of the confirmation:
	// every host's goes lower between them.
	_, api, _ := propose(`{"host":"api.example.net","challenge":20,"tarpit":50,"block":55,"reason":"x"}`)
	put(`{"challenge":20,"tarpit":50,"block":52}`)
	pr, _ = e.a.MCP.Proposal(api)
	mw = &memWriter{h: http.Header{}}
	proposalKinds["thresholds"].apply(e.a, mw, httptest.NewRequest("POST", "/api/mcp/proposals/"+api+"/confirm", nil), pr)
	if mw.code != 409 || !strings.Contains(mw.buf.String(), "only lowers") {
		t.Fatalf("applied when no longer stricter: %d %s", mw.code, mw.buf.String())
	}
	if th := e.a.Edge.Engine.Rules().For("api.example.net"); th.Block != 52 {
		t.Fatalf("written: %+v", th)
	}
	// The list shows what decides a host without its own now.
	for _, v := range e.proposals("carol", "admins").Proposals {
		if v.ID == api && v.Deciding != "challenge 20, tarpit 50, block 52" {
			t.Fatalf("deciding: %+v", v)
		}
	}
}

// Stricter is per value, and the tarpit's only where a tarpitted request
// is blocked after the wait.
func TestStricterThresholds(t *testing.T) {
	th := func(c, tp, b int) engine.Thresholds { return engine.Thresholds{Challenge: c, Tarpit: tp, Block: b} }
	for _, c := range []struct {
		now, to       engine.Thresholds
		forward, then bool // allowed with tarpit.then forward, with block
	}{
		{th(30, 50, 80), th(30, 50, 80), false, false},
		{th(30, 50, 80), th(20, 50, 80), true, true},
		{th(30, 50, 80), th(30, 50, 70), true, true},
		{th(30, 50, 80), th(30, 40, 80), false, true},
		{th(30, 50, 80), th(30, 0, 80), false, false},
		{th(30, 0, 80), th(30, 60, 80), false, true},
		{th(30, 50, 80), th(30, 50, 90), false, false},
		{th(30, 50, 80), th(0, 50, 80), false, false},
		{th(0, 50, 80), th(20, 50, 80), true, true},
	} {
		if err := stricterThresholds(c.to, c.now, false); (err == nil) != c.forward {
			t.Errorf("%v to %v, forward: %v", c.now, c.to, err)
		}
		if err := stricterThresholds(c.to, c.now, true); (err == nil) != c.then {
			t.Errorf("%v to %v, then block: %v", c.now, c.to, err)
		}
	}
}

func TestParseThresholds(t *testing.T) {
	for _, v := range []string{"challenge 1, tarpit 2, block 3", "challenge 0, tarpit 0, block 10000"} {
		if _, ok := parseThresholds(v); !ok {
			t.Errorf("%q refused", v)
		}
	}
	for _, v := range []string{"", "challenge 1, tarpit 2, block 3 ", "challenge 1, tarpit 2, block 3, labyrinth 4", "challenge 01, tarpit 2, block 3", "challenge +1, tarpit 2, block 3"} {
		if _, ok := parseThresholds(v); ok {
			t.Errorf("%q passed", v)
		}
	}
}

// A person's save waits for a confirmed proposal being written, and the
// other way round: both hold thresholdsMu, so neither writes over what
// the other wrote after it checked.
func TestThresholdsSaveWaitsForProposal(t *testing.T) {
	e, _ := newRuleEnv(t, false)
	withConfigFile(t, e.env)
	for _, c := range []struct{ method, path, body string }{
		{"PUT", "/v1/thresholds", `{"host":"shop.example.com","challenge":10,"tarpit":20,"block":40}`},
		{"DELETE", "/v1/thresholds/hosts/shop.example.com", ""},
	} {
		thresholdsMu.Lock()
		done := make(chan int, 1)
		go func() { done <- e.call(c.method, c.path, "admin", []byte(c.body), nil) }()
		select {
		case code := <-done:
			thresholdsMu.Unlock()
			t.Fatalf("%s answered %d while a proposal was being written", c.method, code)
		case <-time.After(200 * time.Millisecond):
		}
		thresholdsMu.Unlock()
		select {
		case code := <-done:
			if code != 200 {
				t.Fatalf("%s: %d", c.method, code)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s never answered", c.method)
		}
	}
}
