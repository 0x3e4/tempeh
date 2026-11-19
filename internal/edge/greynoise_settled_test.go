package edge

import (
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

// GreyNoise is not asked about a client whose answer would change nothing.
func TestGreyNoiseSettled(t *testing.T) {
	block := engine.Match{Rule: "only-dach", Action: engine.ActionBlock, Mode: engine.ModeEnforce}
	shadowBlock := engine.Match{Rule: "maybe", Action: engine.ActionBlock, Mode: engine.ModeShadow}
	scored := engine.Match{Rule: "scripted-client", Action: engine.ActionScore, Score: 90, Mode: engine.ModeEnforce}
	for _, c := range []struct {
		name    string
		banned  bool
		client  engine.ClientInfo
		d       engine.Decision
		settled bool
	}{
		{"banned", true, engine.ClientInfo{}, engine.Decision{Action: engine.ActionBlock}, true},
		{"blocked by a rule", false, engine.ClientInfo{}, engine.Decision{Action: engine.ActionBlock, Matches: []engine.Match{scored, block}}, true},
		{"on GreyNoise Block", false, engine.ClientInfo{Feeds: []string{"tor", "greynoise"}}, engine.Decision{Action: engine.ActionChallenge}, true},
		{"a confirmed bot", false, engine.ClientInfo{BotVerified: true}, engine.Decision{Action: engine.ActionTarpit}, true},
		{"blocked by its score", false, engine.ClientInfo{}, engine.Decision{Action: engine.ActionBlock, Score: 90, Matches: []engine.Match{scored}}, false},
		{"a shadow block", false, engine.ClientInfo{}, engine.Decision{Action: engine.ActionAllow, ShadowAction: engine.ActionBlock, Matches: []engine.Match{shadowBlock}}, false},
		{"challenged", false, engine.ClientInfo{Feeds: []string{"tor"}}, engine.Decision{Action: engine.ActionChallenge}, false},
	} {
		req := &engine.Request{Client: c.client}
		if got := greyNoiseSettled(c.banned, req, &c.d); got != c.settled {
			t.Errorf("%s: settled %v, want %v", c.name, got, c.settled)
		}
	}
}
