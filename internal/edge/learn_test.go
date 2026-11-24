package edge

import (
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// What tempeh learns from a decision: an allowed one that a shadow rule
// wanted blocked is not allowed, a host tempeh does not serve is none.
func TestLearnSample(t *testing.T) {
	var ev events.Event
	ev.Request.Time = time.Now()
	ev.Request.Host, ev.Request.Path, ev.Request.Status = "Shop.Example.com:443", "/orders/12345/items", 200
	ev.Request.Client.ASN, ev.Request.Client.UAFamily = 24940, "curl"
	ev.Decision.Action, ev.Decision.ShadowAction, ev.Decision.Score, ev.Decision.ShadowScore = engine.ActionAllow, engine.ActionBlock, 10, 90
	s := LearnSample(&ev)
	if s.Host != "shop.example.com" || s.Route != "/orders/:id/items" || s.Allowed || s.Score != 90 || s.Network != "AS24940" || s.UAFamily != "curl" {
		t.Errorf("sample: %+v", s)
	}
	ev.Decision.ShadowAction, ev.Decision.Reason = engine.ActionAllow, ReasonMisdirected
	if s := LearnSample(&ev); !s.Allowed || s.Host != "" {
		t.Errorf("misdirected: %+v", s)
	}
}
