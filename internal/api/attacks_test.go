package api

import (
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/campaign"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/learn"
)

// The attacks are listed in the order they matter, and one comes alone
// with its lists; a kind tempeh does not have is refused.
func TestAttacksAPI(t *testing.T) {
	e := setup(t)
	e.a.Edge.Attacks = campaign.New()
	for i := range 25 {
		ev := &events.Event{}
		ev.Request = engine.Request{ID: "r", Time: time.Now().Add(time.Duration(i) * time.Second), ClientIP: "203.0.113.7", Method: "GET", Host: "shop.example.com", Path: "/.env", Status: 403}
		ev.Decision = engine.Decision{Action: engine.ActionBlock,
			Matches: []engine.Match{{Rule: "sensitive-files", Source: "policy", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Tags: []string{"recon"}}}}
		e.a.Edge.Attacks.Observe(ev, nil)
	}
	var list campaign.List
	if code := e.call("GET", "/v1/attacks?host=shop.example.com", "reader", nil, &list); code != 200 {
		t.Fatalf("%d", code)
	}
	if len(list.Open) != 1 || list.Open[0].Kind != campaign.Recon || list.Open[0].Requests != 25 || list.Open[0].Summary == "" {
		t.Fatalf("%+v", list)
	}
	var one campaign.View
	if code := e.call("GET", "/v1/attacks/"+list.Open[0].ID, "reader", nil, &one); code != 200 || one.Paths[0].Key != "/.env" {
		t.Errorf("%d %+v", code, one)
	}
	if code := e.call("GET", "/v1/attacks/nope", "reader", nil, nil); code != 404 {
		t.Errorf("unknown: %d", code)
	}
	if code := e.call("GET", "/v1/attacks?kind=ddos", "reader", nil, nil); code != 400 {
		t.Errorf("bad kind: %d", code)
	}
}

// A TLS fingerprint's ban is offered by the fingerprint, only where the
// server can tell no host's visitors had it: never without learning.
func TestAttackJA4Ban(t *testing.T) {
	e := setup(t)
	e.a.Edge.Attacks = campaign.New()
	for i := range 25 {
		ev := &events.Event{}
		ev.Request = engine.Request{ID: "r", Time: time.Now().Add(time.Duration(i) * time.Second), ClientIP: "203.0.113.7", Method: "GET", Host: "shop.example.com", Path: "/.env", Status: 403}
		ev.Request.TLS.JA4, ev.Request.Client.UAFamily = "t13d1516h2_8daaf6152771_e5627efa2ab1", "headlesschrome"
		ev.Decision = engine.Decision{Action: engine.ActionBlock,
			Matches: []engine.Match{{Rule: "sensitive-files", Source: "policy", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Tags: []string{"recon"}}}}
		e.a.Edge.Attacks.Observe(ev, nil)
	}
	ban := func() bool {
		var l campaign.List
		if code := e.call("GET", "/v1/attacks", "reader", nil, &l); code != 200 || len(l.Open) != 1 {
			t.Fatalf("%d %+v", code, l)
		}
		return l.Open[0].BanJA4
	}
	e.a.Edge.Learn = nil
	if ban() {
		t.Error("offered without learning")
	}
	e.a.Edge.Learn = learn.New(learn.Config{MaxHosts: 10, GoodBelow: 25})
	if !ban() {
		t.Error("a fingerprint no visitor had is not offered")
	}
}
