package engine

import "testing"

type fixed struct {
	meta Meta
	res  Tri
}

func (f *fixed) Meta() *Meta                       { return &f.meta }
func (f *fixed) Eval(*Request, Phase) (Tri, error) { return f.res, nil }

func rule(id string, a Action, score int, mode Mode, res Tri) Rule {
	return &fixed{Meta{ID: id, Action: a, Score: score, Mode: mode, Source: "test"}, res}
}

func TestDecisions(t *testing.T) {
	th := Thresholds{Tarpit: 50, Block: 80}
	cases := []struct {
		name         string
		rules        []Rule
		want, shadow Action
		score        int
	}{
		{"nothing", []Rule{rule("a", ActionScore, 10, ModeEnforce, False)}, ActionAllow, ActionAllow, 0},
		{"below tarpit", []Rule{rule("a", ActionScore, 40, ModeEnforce, True)}, ActionAllow, ActionAllow, 40},
		{"tarpit by score", []Rule{rule("a", ActionScore, 30, ModeEnforce, True), rule("b", ActionScore, 30, ModeEnforce, True)}, ActionTarpit, ActionTarpit, 60},
		{"block by score", []Rule{rule("a", ActionScore, 90, ModeEnforce, True)}, ActionBlock, ActionBlock, 90},
		{"explicit block", []Rule{rule("a", ActionBlock, 0, ModeEnforce, True)}, ActionBlock, ActionBlock, 0},
		{"allow wins", []Rule{rule("a", ActionBlock, 0, ModeEnforce, True), rule("ok", ActionAllow, 0, ModeEnforce, True)}, ActionAllow, ActionAllow, 0},
		{"shadow only", []Rule{rule("a", ActionBlock, 0, ModeShadow, True)}, ActionAllow, ActionBlock, 0},
		{"off", []Rule{rule("a", ActionBlock, 0, ModeOff, True)}, ActionAllow, ActionAllow, 0},
		{"unknown defers", []Rule{rule("a", ActionBlock, 0, ModeEnforce, Unknown)}, ActionAllow, ActionAllow, 0},
	}
	for _, c := range cases {
		d := NewRuleSet(c.rules, th).Evaluate(&Request{})
		if d.Action != c.want || d.ShadowAction != c.shadow || d.Score != c.score {
			t.Errorf("%s: got %s/%s score %d, want %s/%s score %d", c.name, d.Action, d.ShadowAction, d.Score, c.want, c.shadow, c.score)
		}
	}
}

func TestChallenge(t *testing.T) {
	th := Thresholds{Challenge: 20, Tarpit: 50, Block: 80}
	cases := []struct {
		name         string
		rules        []Rule
		want, shadow Action
	}{
		{"below", []Rule{rule("a", ActionScore, 10, ModeEnforce, True)}, ActionAllow, ActionAllow},
		{"by score", []Rule{rule("a", ActionScore, 30, ModeEnforce, True)}, ActionChallenge, ActionChallenge},
		{"tarpit wins", []Rule{rule("a", ActionScore, 60, ModeEnforce, True)}, ActionTarpit, ActionTarpit},
		{"explicit", []Rule{rule("c", ActionChallenge, 0, ModeEnforce, True)}, ActionChallenge, ActionChallenge},
		{"explicit tarpit wins", []Rule{rule("c", ActionChallenge, 0, ModeEnforce, True), rule("t", ActionTarpit, 0, ModeEnforce, True)}, ActionTarpit, ActionTarpit},
		{"shadow", []Rule{rule("c", ActionChallenge, 0, ModeShadow, True)}, ActionAllow, ActionChallenge},
	}
	for _, c := range cases {
		d := NewRuleSet(c.rules, th).Evaluate(&Request{})
		if d.Action != c.want || d.ShadowAction != c.shadow {
			t.Errorf("%s: got %s/%s, want %s/%s", c.name, d.Action, d.ShadowAction, c.want, c.shadow)
		}
	}
	// Without a challenge threshold, a score never challenges.
	if d := NewRuleSet([]Rule{rule("a", ActionScore, 30, ModeEnforce, True)}, Thresholds{Tarpit: 50, Block: 80}).Evaluate(&Request{}); d.Action != ActionAllow {
		t.Errorf("no threshold: got %s", d.Action)
	}
}

func TestReputationAndResponsePhase(t *testing.T) {
	th := Thresholds{Tarpit: 50, Block: 80}
	deferred := rule("webshell", ActionScore, 90, ModeEnforce, Unknown)
	rs := NewRuleSet([]Rule{deferred}, th)

	req := &Request{}
	req.Client.Penalty = 500 // capped at the block threshold
	d := rs.Evaluate(req)
	if d.Action != ActionBlock || d.Score != 80 || d.Matches[0].Rule != "reputation" {
		t.Fatalf("reputation: %+v", d)
	}

	deferred.(*fixed).res = True
	matches, penalty := rs.EvaluateResponse(req, &d)
	if len(matches) != 1 || penalty != 90 {
		t.Fatalf("response phase: %+v penalty %v", matches, penalty)
	}
}

func TestVariants(t *testing.T) {
	got := Variants("%252e%252e%252f")
	if len(got) != 3 || got[2] != "../" {
		t.Fatalf("Variants = %q", got)
	}
	if got := Decode("a%zzb+c"); got != "a%zzb c" {
		t.Fatalf("Decode malformed = %q", got)
	}
}

func TestNormalizePath(t *testing.T) {
	cases := map[string]string{
		"/%6cogin": "/login", "//login": "/login", "/./login": "/login", "/a/../login": "/login",
		"/dir/": "/dir/", "/": "/", "": "/", "/a+b": "/a+b", "/../../etc/passwd": "/etc/passwd",
	}
	for in, want := range cases {
		if got := NormalizePath(in); got != want {
			t.Errorf("NormalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSnapshotDropsMemo(t *testing.T) {
	r := &Request{Path: "/x", Headers: map[string]string{}}
	r.Activation()
	r.Memo("k", func(*Request) []string { return []string{"v"} })
	if s := r.Snapshot(); s.memo != nil || r.memo == nil {
		t.Fatal("snapshot should drop the memo and leave the original intact")
	}
}
