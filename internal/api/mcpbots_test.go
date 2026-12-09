package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// An admin's client proposes to challenge or block a category of bots;
// it changes when they confirm it, as they would have changed it. Never
// allow or verified, which let bots past the rules; never over a setting
// that changed since.
func TestMCPProposeBotAction(t *testing.T) {
	e, _ := newRuleEnv(t, false)
	if e.a.Edge.Bots == nil {
		e.a.Edge.Bots, _ = state.NewBots("")
	}

	_, opAccess, _ := e.signInTicked("ada", "ops", "tempeh:read tempeh:propose", "propose")
	if text, _, isErr := e.callTool(opAccess, "tempeh_propose_bot_action", `{"category":"ai_crawler","action":"block","reason":"x"}`); !isErr ||
		!strings.Contains(text, "admin role") {
		t.Fatalf("an operator's client: %s", text)
	}

	_, access, _ := e.signInTicked("carol", "admins", "tempeh:read tempeh:propose", "propose")
	text, sc, isErr := e.callTool(access, "tempeh_propose_bot_action", `{"category":"ai_crawler","action":"block","reason":"they ignore robots.txt"}`)
	if isErr {
		t.Fatalf("propose: %s", text)
	}
	id, _ := sc["untrusted"].(map[string]any)["proposal"].(string)
	if r, ok := e.a.Edge.BotRule("ai_crawler"); ok {
		t.Fatalf("a proposal changed it: %+v", r)
	}
	if pr, _ := e.a.MCP.Proposal(id); pr.Base != "" || pr.Value != "block" {
		t.Fatalf("kept: %+v", pr)
	}
	for _, bad := range []struct{ args, why string }{
		{`{"category":"ai_crawler","action":"allow","reason":"x"}`, "one of"},
		{`{"category":"ai_crawler","action":"verified","reason":"x"}`, "one of"},
		{`{"category":"people","action":"block","reason":"x"}`, "one of"},
		{`{"category":"ai_crawler","action":"block"}`, "reason is needed"},
	} {
		if text, _, isErr := e.callTool(access, "tempeh_propose_bot_action", bad.args); !isErr || !strings.Contains(text, bad.why) {
			t.Fatalf("%s: %s", bad.args, text)
		}
	}
	// Past the tool's schema, the kind itself takes nothing that lets bots
	// through.
	k := proposalKinds["bot_action"]
	for _, v := range []string{"allow", "verified", "", "Block"} {
		if k.valid(e.a, "ai_crawler", v) == nil {
			t.Fatalf("%q passed", v)
		}
	}
	if k.valid(e.a, "people", "block") == nil {
		t.Fatal("an unknown category passed")
	}

	if code, page := e.decide(id, "confirm", "carol", "admins", fromPage); code != 200 {
		t.Fatalf("confirm: %d %s", code, page)
	}
	if r, ok := e.a.Edge.BotRule("ai_crawler"); !ok || r.Action != state.BotBlock || r.By != "carol" {
		t.Fatalf("made: %v %+v", ok, r)
	}
	if text, _, isErr := e.callTool(access, "tempeh_propose_bot_action", `{"category":"ai_crawler","action":"block","reason":"x"}`); !isErr ||
		!strings.Contains(text, "already") {
		t.Fatalf("what it is already: %s", text)
	}

	// The setting changes before it is confirmed: nothing is made over it.
	_, sc, _ = e.callTool(access, "tempeh_propose_bot_action", `{"category":"scanner","action":"challenge","reason":"x"}`)
	stale, _ := sc["untrusted"].(map[string]any)["proposal"].(string)
	if err := e.a.Edge.Bots.Set(state.BotRule{Category: "scanner", Action: state.BotBlock, By: "dave", Added: time.Now()}); err != nil {
		t.Fatal(err)
	}
	pr, _ := e.a.MCP.Proposal(stale)
	mw := &memWriter{h: http.Header{}}
	k.apply(e.a, mw, httptest.NewRequest("POST", "/api/mcp/proposals/"+stale+"/confirm", nil), pr)
	if mw.code != 409 {
		t.Fatalf("applied over a changed setting: %d %s", mw.code, mw.buf.String())
	}
	if code, page := e.decide(stale, "confirm", "carol", "admins", fromPage); code != 409 || !strings.Contains(page, "(rules decide then, block now)") {
		t.Fatalf("confirm after it changed: %d %s", code, page)
	}
	if r, _ := e.a.Edge.BotRule("scanner"); r.Action != state.BotBlock {
		t.Fatalf("overwritten: %+v", r)
	}

	// Only ever stricter: challenge where unverified bots are blocked
	// would let more through.
	for _, c := range []struct {
		now, to string
		ok      bool
	}{
		{state.BotBlock, state.BotChallenge, false},
		{state.BotVerified, state.BotChallenge, false},
		{state.BotVerified, state.BotBlock, true},
		{state.BotAllow, state.BotChallenge, true},
		{state.BotChallenge, state.BotBlock, true},
	} {
		if err := e.a.Edge.Bots.Set(state.BotRule{Category: "seo", Action: c.now, By: "dave", Added: time.Now()}); err != nil {
			t.Fatal(err)
		}
		text, _, isErr := e.callTool(access, "tempeh_propose_bot_action", `{"category":"seo","action":"`+c.to+`","reason":"x"}`)
		if isErr == c.ok || !c.ok && !strings.Contains(text, "stricter") {
			t.Fatalf("%s to %s: %s", c.now, c.to, text)
		}
	}

	// A proposal in the shared table that this tempeh would not take is
	// not made, whatever else holds.
	forged, _, err := e.a.MCP.Propose(state.MCPProposal{Grant: pr.Grant, User: pr.User, Owner: pr.Owner, Client: pr.Client,
		Kind: "bot_action", Target: "monitoring", Value: state.BotAllow, Base: ""})
	if err != nil {
		t.Fatal(err)
	}
	if code, page := e.decide(forged.ID, "confirm", "carol", "admins", fromPage); code != 409 || !strings.Contains(page, "does not make") {
		t.Fatalf("a forged proposal: %d %s", code, page)
	}
	if r, ok := e.a.Edge.BotRule("monitoring"); ok {
		t.Fatalf("made: %+v", r)
	}
}
