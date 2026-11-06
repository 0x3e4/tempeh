package edge

import (
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

// The lists name a bot by whether its claim held: verified, not verified
// (the operator documents a check and it failed) or unverifiable (tempeh
// has no check for it).
func TestBotNames(t *testing.T) {
	for _, tc := range []struct {
		c       engine.ClientInfo
		bot, ai string
	}{
		{engine.ClientInfo{}, "", ""},
		{engine.ClientInfo{Bot: "Googlebot", Category: "search_engine", BotVerified: true, Verifiable: true}, "Googlebot (verified)", ""},
		{engine.ClientInfo{Bot: "ClaudeBot", Category: "ai_crawler", BotVerified: true, Verifiable: true}, "ClaudeBot (verified)", "ClaudeBot (verified)"},
		{engine.ClientInfo{Bot: "ClaudeBot", Category: "ai_crawler", Verifiable: true}, "ClaudeBot (not verified)", "ClaudeBot (not verified)"},
		{engine.ClientInfo{Bot: "meta-externalagent", Category: "ai_crawler"}, "meta-externalagent (unverifiable)", "meta-externalagent (unverifiable)"},
		{engine.ClientInfo{Category: "ai_agent"}, "", ""},
	} {
		if got := BotName(&tc.c); got != tc.bot {
			t.Errorf("BotName %+v: %q, want %q", tc.c, got, tc.bot)
		}
		if got := AIClient(&tc.c); got != tc.ai {
			t.Errorf("AIClient %+v: %q, want %q", tc.c, got, tc.ai)
		}
	}
}

func TestMCPCallName(t *testing.T) {
	for _, tc := range []struct {
		m    engine.MCPInfo
		want string
	}{
		{engine.MCPInfo{}, ""},
		{engine.MCPInfo{Endpoint: "docs", Kind: "stream"}, ""},
		{engine.MCPInfo{Endpoint: "docs", Kind: "message", Methods: []string{"tools/list"}}, "docs: tools/list"},
		{engine.MCPInfo{Endpoint: "docs", Kind: "message", Methods: []string{"tools/call"}, Tools: []string{"search"}}, "docs: tools/call search"},
	} {
		if got := MCPCall(&tc.m); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.m, got, tc.want)
		}
	}
}
