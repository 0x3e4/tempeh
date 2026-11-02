package edge

import (
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/state"
)

func TestBotRules(t *testing.T) {
	h := newHarness(t, "")
	gptbot := map[string]string{"User-Agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"}
	_, ev := h.get("/", gptbot)
	if ev.Request.Client.BotScore != 100 {
		t.Errorf("a declared bot scores %d", ev.Request.Client.BotScore)
	}
	set := func(action string) {
		t.Helper()
		if err := h.srv.Bots.Set(state.BotRule{Category: "ai_crawler", Action: action, Added: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	match := func(ev engine.Decision) string {
		for _, m := range ev.Matches {
			if m.Rule == "bots.ai_crawler" {
				return m.Title
			}
		}
		return ""
	}

	set(state.BotBlock)
	resp, ev := h.get("/", gptbot)
	if resp.StatusCode != 403 || ev.Decision.Action != engine.ActionBlock || match(ev.Decision) != "ai_crawler bots are blocked" {
		t.Errorf("block: %d %+v", resp.StatusCode, ev.Decision)
	}
	set(state.BotChallenge)
	if _, ev = h.get("/", gptbot); ev.Decision.Action != engine.ActionChallenge {
		t.Errorf("challenge: %+v", ev.Decision)
	}
	set(state.BotVerified) // the harness verifies nobody
	if _, ev = h.get("/", gptbot); ev.Decision.Action != engine.ActionBlock || match(ev.Decision) != "unverified ai_crawler bots are blocked" {
		t.Errorf("verified only: %+v", ev.Decision)
	}
	// The blocks above cost reputation, so the rules may now block too.
	set(state.BotAllow)
	if _, ev = h.get("/", gptbot); match(ev.Decision) != "" || strings.Contains(ev.Decision.Reason, "bots") {
		t.Errorf("allow verified, an unverified one: %+v", ev.Decision)
	}
	h.srv.Bots.Remove("ai_crawler")
	if _, ev = h.get("/", gptbot); match(ev.Decision) != "" {
		t.Errorf("removed: %+v", ev.Decision)
	}

	// Browsers are no bots, and a real one scores low.
	set(state.BotBlock)
	resp, ev = h.get("/", browserHeaders)
	if resp.StatusCode != 200 || ev.Request.Client.BotScore >= 40 {
		t.Errorf("browser: %d, bot score %d", resp.StatusCode, ev.Request.Client.BotScore)
	}
}

func TestApplyBots(t *testing.T) {
	s := &Server{}
	s.Bots, _ = state.NewBots("")
	s.Bots.Set(state.BotRule{Category: "search_engine", Action: state.BotAllow})
	s.Bots.Set(state.BotRule{Category: "ai_crawler", Action: state.BotChallenge})
	rc := func(cat string, verified bool, d engine.Decision) *reqCtx {
		return &reqCtx{req: &engine.Request{Client: engine.ClientInfo{Bot: "x", Category: cat, BotVerified: verified}}, decision: d}
	}

	// allow lets a verified bot past what the rules decided.
	r := rc("search_engine", true, engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock, Reason: "rate"})
	s.applyBots(r)
	if r.decision.Action != engine.ActionAllow || r.decision.ShadowAction != engine.ActionAllow {
		t.Errorf("verified, allowed: %+v", r.decision)
	}
	// challenge never softens a block, and an enforced allow rule wins.
	r = rc("ai_crawler", false, engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock, Reason: "rate"})
	s.applyBots(r)
	if r.decision.Action != engine.ActionBlock || r.decision.Reason != "rate" {
		t.Errorf("challenge over a block: %+v", r.decision)
	}
	r = rc("ai_crawler", false, engine.Decision{Action: engine.ActionAllow, ShadowAction: engine.ActionAllow,
		Matches: []engine.Match{{Rule: "partner", Action: engine.ActionAllow, Mode: engine.ModeEnforce}}})
	s.applyBots(r)
	if r.decision.Action != engine.ActionAllow || len(r.decision.Matches) != 1 {
		t.Errorf("an allow rule: %+v", r.decision)
	}
	// A category without a rule, and a client that names no bot.
	r = rc("seo", false, engine.Decision{Action: engine.ActionAllow})
	s.applyBots(r)
	nobot := &reqCtx{req: &engine.Request{Client: engine.ClientInfo{Category: "ai_crawler"}}, decision: engine.Decision{Action: engine.ActionAllow}}
	s.applyBots(nobot)
	if r.decision.Action != engine.ActionAllow || nobot.decision.Action != engine.ActionAllow {
		t.Errorf("untouched: %+v %+v", r.decision, nobot.decision)
	}
}
