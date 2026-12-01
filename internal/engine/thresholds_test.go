package engine

import "testing"

func n(v int) *int { return &v }

// The closest entry of thresholds.hosts decides; what it leaves out is
// thresholds'.
func TestThresholdsFor(t *testing.T) {
	base := Thresholds{Tarpit: 50, Block: 80}
	hosts := []HostRule{
		{Pattern: "*.example.com", HostThresholds: HostThresholds{Block: n(100)}},
		{Pattern: "shop.example.com", HostThresholds: HostThresholds{Challenge: n(20), Block: n(60)}},
		{Pattern: "*.api.example.com", HostThresholds: HostThresholds{Tarpit: n(0), Block: n(120)}},
	}
	SortHostRules(hosts)
	if hosts[0].Pattern != "shop.example.com" || hosts[1].Pattern != "*.api.example.com" {
		t.Fatalf("order %+v", hosts)
	}
	for host, want := range map[string]Thresholds{
		"shop.example.com":      {Challenge: 20, Tarpit: 50, Block: 60},
		"Shop.Example.com:8443": {Challenge: 20, Tarpit: 50, Block: 60},
		"v1.api.example.com":    {Tarpit: 0, Block: 120},
		"api.example.com":       {Tarpit: 50, Block: 100}, // *.api is for what is under it
		"blog.example.com":      {Tarpit: 50, Block: 100},
		"example.com":           base,
		"example.org":           base,
		"":                      base,
	} {
		if got := ThresholdsFor(base, hosts, host); got != want {
			t.Errorf("%q: %+v, want %+v", host, got, want)
		}
	}
	if (Thresholds{Block: 0}).Valid() == "" || (Thresholds{Challenge: 60, Tarpit: 50, Block: 80}).Valid() == "" || (Thresholds{Tarpit: 50, Block: 80}).Valid() != "" {
		t.Error("Valid")
	}
}

// A request is decided by its host's thresholds: the score, the shadow
// view, the reputation's cap and what the response phase holds against
// the client.
func TestHostThresholds(t *testing.T) {
	late := rule("late", ActionTarpit, 0, ModeEnforce, Unknown)
	rs := NewRuleSet([]Rule{rule("a", ActionScore, 65, ModeEnforce, True), rule("s", ActionScore, 30, ModeShadow, True), late},
		Thresholds{Tarpit: 50, Block: 80})
	rs.Hosts = []HostRule{{Pattern: "shop.example.com", HostThresholds: HostThresholds{Tarpit: n(40), Block: n(60)}}}

	if d := rs.Evaluate(&Request{Host: "blog.example.com"}); d.Action != ActionTarpit || d.ShadowAction != ActionBlock {
		t.Errorf("elsewhere: %s/%s", d.Action, d.ShadowAction)
	}
	if d := rs.Evaluate(&Request{Host: "shop.example.com"}); d.Action != ActionBlock || d.Reason != "score 65 >= 60" {
		t.Errorf("the shop: %s %q", d.Action, d.Reason)
	}

	// Reputation counts up to the host's block.
	clean := NewRuleSet(nil, Thresholds{Tarpit: 50, Block: 80})
	clean.Hosts = rs.Hosts
	req := &Request{Host: "shop.example.com"}
	req.Client.Penalty = 500
	if d := clean.Evaluate(req); d.Score != 60 || d.Action != ActionBlock {
		t.Errorf("reputation at the shop: %d %s", d.Score, d.Action)
	}
	req.Host = "blog.example.com"
	if d := clean.Evaluate(req); d.Score != 80 {
		t.Errorf("reputation elsewhere: %d", d.Score)
	}

	// The response phase: a tarpit rule costs the host's tarpit.
	for host, want := range map[string]float64{"shop.example.com": 40, "blog.example.com": 50} {
		req := &Request{Host: host}
		late.(*fixed).res = Unknown
		d := rs.Evaluate(req)
		late.(*fixed).res = True
		if _, penalty := rs.EvaluateResponse(req, &d); penalty != want {
			t.Errorf("%s: penalty %v, want %v", host, penalty, want)
		}
	}
}

func TestLowestBlock(t *testing.T) {
	n := func(v int) *int { return &v }
	s := &RuleSet{Thresholds: Thresholds{Challenge: 50, Block: 80}}
	if got := s.LowestBlock(); got != 80 {
		t.Errorf("no hosts: %d", got)
	}
	s.Hosts = []HostRule{{Pattern: "lax.example.com", HostThresholds: HostThresholds{Block: n(200)}},
		{Pattern: "*.example.com", HostThresholds: HostThresholds{Challenge: n(20)}},
		{Pattern: "shop.example.com", HostThresholds: HostThresholds{Block: n(60)}}}
	if got := s.LowestBlock(); got != 60 {
		t.Errorf("hosts: %d", got)
	}
	s.Thresholds.Block = 0
	if got := s.LowestBlock(); got != 60 {
		t.Errorf("only hosts block: %d", got)
	}
}
