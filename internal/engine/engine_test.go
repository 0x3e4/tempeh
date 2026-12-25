package engine

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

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

// An enforced allow rule decides: what else matched is kept, overruled,
// and counts nowhere: no score in either view, no hit, nothing after the
// response held against the client.
func TestAllowOverrules(t *testing.T) {
	late := rule("late", ActionScore, 40, ModeEnforce, True)
	late.Meta().Phase = PhaseResponse
	rs := NewRuleSet([]Rule{
		rule("bonus", ActionScore, -20, ModeEnforce, True),
		rule("keyword", ActionScore, 30, ModeEnforce, True),
		rule("shadowy", ActionBlock, 0, ModeShadow, True),
		rule("mine", ActionAllow, 0, ModeEnforce, True),
		late,
	}, Thresholds{Tarpit: 50, Block: 80})
	d := rs.Evaluate(&Request{Client: ClientInfo{Penalty: 30}})
	if d.Action != ActionAllow || d.ShadowAction != ActionAllow || d.Trusted != "mine" || d.Score != 0 || d.ShadowScore != 0 {
		t.Fatalf("%+v", d)
	}
	for _, m := range d.Matches {
		if m.Overruled != (m.Rule != "mine") {
			t.Errorf("%s: overruled %v", m.Rule, m.Overruled)
		}
	}
	ms, penalty := rs.EvaluateResponse(&Request{Status: 200}, &d)
	if len(ms) != 1 || !ms[0].Overruled || penalty != 0 {
		t.Errorf("after the response: %+v, penalty %v", ms, penalty)
	}
	for _, s := range rs.Stats() {
		if want := map[string]uint64{"mine": 1}[s.ID]; s.Hits != want {
			t.Errorf("%s: %d hits, want %d", s.ID, s.Hits, want)
		}
	}

	// Two allow rules: both are hits, the first decides. A dry run counts
	// no hit at all.
	two := NewRuleSet([]Rule{rule("first", ActionAllow, 0, ModeEnforce, True), rule("second", ActionAllow, 0, ModeEnforce, True),
		rule("keyword", ActionScore, 30, ModeEnforce, True)}, Thresholds{Tarpit: 50, Block: 80})
	if d := two.Evaluate(&Request{DryRun: true}); d.Trusted != "first" || d.Matches[1].Overruled || !d.Matches[2].Overruled {
		t.Errorf("two allow rules: %+v", d)
	}
	two.Evaluate(&Request{})
	for _, s := range two.Stats() {
		if want := map[string]uint64{"first": 1, "second": 1}[s.ID]; s.Hits != want {
			t.Errorf("%s: %d hits, want %d", s.ID, s.Hits, want)
		}
	}

	// An allow rule in shadow decides nothing, and overrules nothing.
	d = NewRuleSet([]Rule{rule("keyword", ActionScore, 30, ModeEnforce, True), rule("maybe", ActionAllow, 0, ModeShadow, True)},
		Thresholds{Tarpit: 50, Block: 80}).Evaluate(&Request{})
	if d.Trusted != "" || d.Score != 30 || d.Matches[0].Overruled {
		t.Errorf("shadow allow: %+v", d)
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

func TestEndpointPath(t *testing.T) {
	for in, want := range map[string]string{
		"/mcp": "/mcp", "/MCP": "/mcp", "/mcp/": "/mcp", "/mcp;x=1": "/mcp", "/a;b/C;d/": "/a/c",
		"//MCP/./": "/mcp", "/%4dcp": "/mcp", "/": "/", ";x": "/", "": "/",
		// Tomcat drops the parameter, then resolves the "..".
		"/x/..;/mcp": "/mcp", "/x/..;a=b/mcp/sse": "/mcp/sse",
		// IIS: a backslash is a slash. Unicode case: ſ is s, K (Kelvin) is k.
		"/x\\..\\mcp": "/mcp", "/ſignin": "/signin", "/Key": "/key",
		// Decoded once only: what the server sees as %2e%2e stays under /mcp.
		"/mcp/%252e%252e/x": "/mcp/%2e%2e/x",
	} {
		if got := EndpointPath(NormalizePath(in)); got != want {
			t.Errorf("EndpointPath(%q) = %q, want %q", in, got, want)
		}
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

type failing struct{ meta Meta }

func (f *failing) Meta() *Meta { return &f.meta }
func (f *failing) Eval(*Request, Phase) (Tri, error) {
	return False, errFailing
}

var errFailing = errorString("cost limit exceeded")

type errorString string

func (e errorString) Error() string { return string(e) }

// A client can make a rule error on purpose. Failing closed, an enforced
// rule that decides counts as matched; one that only scores or allows, or
// runs in shadow, is still skipped.
func TestRuleErrors(t *testing.T) {
	th := Thresholds{Tarpit: 50, Block: 80}
	block := &failing{Meta{ID: "b", Action: ActionBlock, Mode: ModeEnforce, Source: "test"}}
	score := &failing{Meta{ID: "s", Action: ActionScore, Score: 90, Mode: ModeEnforce, Source: "test"}}
	shadow := &failing{Meta{ID: "w", Action: ActionBlock, Mode: ModeShadow, Source: "test"}}
	for _, c := range []struct {
		closed bool
		rules  []Rule
		want   Action
	}{
		{false, []Rule{block}, ActionAllow},
		{true, []Rule{block}, ActionBlock},
		{true, []Rule{score}, ActionAllow},
		{true, []Rule{shadow}, ActionAllow},
	} {
		rs := NewRuleSet(c.rules, th)
		rs.FailClosed = c.closed
		d := rs.Evaluate(&Request{})
		if d.Action != c.want || len(d.Errors) != 1 {
			t.Errorf("closed=%v %s: %s, errors %v", c.closed, c.rules[0].Meta().ID, d.Action, d.Errors)
		}
	}
}

// A dry run is judged but not counted.
func TestDryRunCountsNothing(t *testing.T) {
	rs := NewRuleSet([]Rule{rule("a", ActionBlock, 0, ModeEnforce, True), &failing{Meta{ID: "f", Action: ActionScore, Mode: ModeEnforce}}},
		Thresholds{Block: 80})
	if d := rs.Evaluate(&Request{DryRun: true}); d.Action != ActionBlock {
		t.Fatalf("not judged: %s", d.Action)
	}
	for _, st := range rs.Stats() {
		if st.Hits != 0 || st.Errors != 0 {
			t.Fatalf("%s counted: %d hits, %d errors", st.Meta.ID, st.Hits, st.Errors)
		}
	}
}

// A reload keeps the counts of the rules that stay, also those of requests
// still on the old set; a new rule starts at 0, and an ID twice counts apart.
func TestSwapKeepsCounts(t *testing.T) {
	th := Thresholds{Block: 80}
	old := NewRuleSet([]Rule{rule("a", ActionScore, 10, ModeEnforce, True), rule("gone", ActionScore, 10, ModeEnforce, True)}, th)
	e := New(old)
	old.Evaluate(&Request{})
	old.Evaluate(&Request{})
	fresh := NewRuleSet([]Rule{rule("a", ActionScore, 20, ModeShadow, True), rule("new", ActionScore, 10, ModeEnforce, True),
		rule("a", ActionScore, 10, ModeEnforce, True)}, th)
	e.Swap(fresh)
	old.Evaluate(&Request{}) // in flight when the set changed
	e.Rules().Evaluate(&Request{})
	got := map[int]uint64{}
	for i, st := range e.Rules().Stats() {
		got[i] = st.Hits
	}
	if got[0] != 4 || got[1] != 1 || got[2] != 1 {
		t.Fatalf("hits after the swap: %v, want a=4, new=1, second a=1", got)
	}
	again := NewRuleSet([]Rule{rule("gone", ActionScore, 10, ModeEnforce, True)}, th)
	e.Swap(again)
	if st := e.Rules().Stats()[0]; st.Hits != 0 {
		t.Fatalf("a rule removed and added again: %d hits, want 0", st.Hits)
	}
}

// costly goes past its cost limit.
type costly struct{ meta Meta }

func (c *costly) Meta() *Meta { return &c.meta }
func (c *costly) Eval(*Request, Phase) (Tri, error) {
	return False, fmt.Errorf("%w (test)", ErrCostLimit)
}

// A rule past its cost limit counts as matched if it decides and is
// enforced, whatever fail_open says: the client sizes the request. One
// that allows, scores or runs in shadow is still skipped: matching an
// allow rule would let the padded request in.
func TestCostLimitFailsClosed(t *testing.T) {
	th := Thresholds{Tarpit: 50, Block: 80}
	for _, c := range []struct {
		rule Rule
		want Action
	}{
		{&costly{Meta{ID: "b", Action: ActionBlock, Mode: ModeEnforce}}, ActionBlock},
		{&costly{Meta{ID: "t", Action: ActionTarpit, Mode: ModeEnforce}}, ActionTarpit},
		{&costly{Meta{ID: "a", Action: ActionAllow, Mode: ModeEnforce}}, ActionAllow},
		{&costly{Meta{ID: "s", Action: ActionScore, Score: 90, Mode: ModeEnforce}}, ActionAllow},
		{&costly{Meta{ID: "w", Action: ActionBlock, Mode: ModeShadow}}, ActionAllow},
	} {
		rs := NewRuleSet([]Rule{c.rule}, th) // fail_open: FailClosed is false
		d := rs.Evaluate(&Request{})
		if d.Action != c.want || len(d.Errors) != 1 {
			t.Errorf("%s: %s, errors %v", c.rule.Meta().ID, d.Action, d.Errors)
		}
		if c.want == ActionBlock && (len(d.Matches) != 1 || !d.Matches[0].Errored) {
			t.Errorf("%s: the match is not marked as errored: %+v", c.rule.Meta().ID, d.Matches)
		}
		// Shadow mode shows what enforcing the rule would do.
		if c.rule.Meta().Mode == ModeShadow && d.ShadowAction != ActionBlock {
			t.Errorf("%s: shadow action %s, want block", c.rule.Meta().ID, d.ShadowAction)
		}
	}
}

// A block is the reputation's alone only if the reputation reaches the
// block threshold by itself and the request's own rules would not have
// refused it at all.
func TestOnlyReputation(t *testing.T) {
	th := Thresholds{Tarpit: 50, Block: 80}
	for _, c := range []struct {
		rep, own int
		want     bool
	}{
		{80, 0, true},   // an ordinary request of a client with a bad name
		{80, 40, true},  // its own score alone would not have refused it
		{80, 55, false}, // its own score alone would have tarpitted it
		{25, 60, false}, // the block needed the request's own score
	} {
		d := Decision{Action: ActionBlock, Reason: "score 85 >= 80", Score: c.rep + c.own,
			Matches: []Match{{Rule: "reputation", Source: "state", Score: c.rep}}}
		if got := d.OnlyReputation(th); got != c.want {
			t.Errorf("reputation %d, own %d: %v", c.rep, c.own, got)
		}
	}
	rule := Decision{Action: ActionBlock, Reason: "sensitive-files", Score: 80,
		Matches: []Match{{Rule: "reputation", Source: "state", Score: 80}}}
	if rule.OnlyReputation(th) {
		t.Error("a rule's block counted as the reputation's")
	}
}

type condFn func(*Request) (bool, error)

func (f condFn) Holds(r *Request) (bool, error) { return f(r) }

// An exception takes a rule's match where it holds: the match is kept,
// overruled and named, scores nothing and is no hit; elsewhere the rule
// is as before. An exception that fails leaves the rule be. One on an
// allow rule takes its trust.
func TestExceptions(t *testing.T) {
	onGit := condFn(func(r *Request) (bool, error) { return r.Host == "git.example.com", nil })
	broken := condFn(func(*Request) (bool, error) { return false, fmt.Errorf("no such field") })
	late := rule("late", ActionScore, 40, ModeEnforce, True)
	late.Meta().Phase = PhaseResponse
	rs := NewRuleSet([]Rule{rule("keyword", ActionScore, 30, ModeEnforce, True), rule("other", ActionScore, 10, ModeEnforce, True),
		rule("mine", ActionAllow, 0, ModeEnforce, True), late}, Thresholds{Tarpit: 50, Block: 80})
	before, _ := rs.Version("keyword")
	rs.SetExceptions(map[string][]Exception{
		"keyword": {{When: `req.host == "git.example.com"`, Note: "our git server", Cond: onGit}},
		"other":   {{When: "broken", Cond: broken}},
		"mine":    {{When: `req.host == "git.example.com"`, Cond: onGit}},
		"late":    {{When: `req.host == "git.example.com"`, Cond: onGit}},
	})
	if after, _ := rs.Version("keyword"); after == before {
		t.Error("an exception left the rule's version")
	}

	d := rs.Evaluate(&Request{Host: "git.example.com"})
	if d.Trusted != "" || d.Score != 10 || len(d.Errors) != 1 {
		t.Fatalf("excepted: %+v", d)
	}
	byRule := map[string]Match{}
	for _, m := range d.Matches {
		byRule[m.Rule] = m
	}
	if m := byRule["keyword"]; !m.Overruled || m.Exception != "our git server" {
		t.Errorf("keyword: %+v", m)
	}
	if m := byRule["mine"]; !m.Overruled || m.Exception != `req.host == "git.example.com"` {
		t.Errorf("an excepted allow rule: %+v", m)
	}
	if m := byRule["other"]; m.Overruled {
		t.Errorf("a broken exception took the match: %+v", m)
	}
	ms, penalty := rs.EvaluateResponse(&Request{Host: "git.example.com", Status: 200}, &d)
	if len(ms) != 1 || ms[0].Exception == "" || penalty != 0 {
		t.Errorf("after the response: %+v %v", ms, penalty)
	}
	for _, s := range rs.Stats() {
		hits, excepted := map[string]uint64{"other": 1}[s.ID], map[string]uint64{"keyword": 1, "mine": 1, "late": 1}[s.ID]
		if s.Hits != hits || s.Excepted != excepted || len(s.Exceptions) != 1 {
			t.Errorf("%s: %d hits, %d excepted, %d exceptions", s.ID, s.Hits, s.Excepted, len(s.Exceptions))
		}
	}

	// Elsewhere the rules match as ever, and the allow rule trusts.
	if d := rs.Evaluate(&Request{Host: "shop.example.com"}); d.Trusted != "mine" {
		t.Errorf("elsewhere: %+v", d)
	}
}

// An allow rule's exception that fails holds: a client must not get the
// trust back by making it fail. A rule that does not match is never asked
// its exceptions, unless it counts.
func TestExceptionFailing(t *testing.T) {
	broken := condFn(func(*Request) (bool, error) { return false, fmt.Errorf("no such key") })
	asked := 0
	counting := condFn(func(*Request) (bool, error) { asked++; return false, nil })
	rs := NewRuleSet([]Rule{rule("mine", ActionAllow, 0, ModeEnforce, True), rule("quiet", ActionScore, 10, ModeEnforce, False)},
		Thresholds{Tarpit: 50, Block: 80})
	rs.SetExceptions(map[string][]Exception{"mine": {{When: "broken", Cond: broken}}, "quiet": {{When: "asked", Cond: counting}}})
	d := rs.Evaluate(&Request{})
	if d.Trusted != "" || len(d.Matches) != 1 || d.Matches[0].Exception != "broken" {
		t.Errorf("a failing exception gave the trust back: %+v", d)
	}
	if asked != 0 {
		t.Errorf("an exception was asked for a rule that did not match: %d", asked)
	}
}

// A match read back from the event log gets its rule's tags again; one of
// a rule the set does not hold, or with tags already, stays as it is.
func TestRetag(t *testing.T) {
	r := rule("probe", ActionBlock, 0, ModeEnforce, True)
	r.Meta().Tags = []string{"recon"}
	rs := NewRuleSet([]Rule{r}, Thresholds{Block: 80})
	ms := []Match{{Rule: "probe"}, {Rule: "gone"}, {Rule: "probe", Tags: []string{"mine"}}}
	rs.Retag(ms)
	if len(ms[0].Tags) != 1 || ms[0].Tags[0] != "recon" || ms[1].Tags != nil || ms[2].Tags[0] != "mine" {
		t.Errorf("%+v", ms)
	}
}

// The rules read the start of a body as body.text, a form's decoded and
// cut to MaxBodyText; a Snapshot, what is stored, has none of it.
func TestBodyText(t *testing.T) {
	r := &Request{}
	r.SetBodyText([]byte("user=xalgotest%31%32%33&pass=s%3Fcret"), "form")
	body := r.Activation()["body"].(map[string]any)
	if body["text"] != "user=xalgotest123&pass=s?cret" {
		t.Errorf("form: %q", body["text"])
	}
	if s := r.Snapshot(); s.bodyText != "" || s.Activation()["body"].(map[string]any)["text"] != "" {
		t.Error("a snapshot keeps the body's text")
	}
	if b, _ := json.Marshal(r); strings.Contains(string(b), "xalgotest") {
		t.Errorf("the body's text in JSON: %s", b)
	}
	r.SetBodyText(append([]byte(strings.Repeat("a", MaxBodyText+10)), 0xff), "json")
	if text := r.Activation()["body"].(map[string]any)["text"].(string); len(text) != MaxBodyText {
		t.Errorf("cut to %d", len(text))
	}
	r.SetBodyText([]byte("a\xffb"), "text")
	if text := r.Activation()["body"].(map[string]any)["text"]; text != "ab" {
		t.Errorf("not UTF-8: %q", text)
	}
	// A stray escape spoils no other value: QueryUnescape would refuse it all.
	for in, want := range map[string]string{
		"name=xalgotest%31%32%33&x=100%": "name=xalgotest123&x=100%",
		"a=1+2&q=%4":                     "a=1 2&q=%4",
		"x=%zz%41%":                      "x=%zzA%",
		"plain":                          "plain",
	} {
		if r.SetBodyText([]byte(in), "form"); r.Activation()["body"].(map[string]any)["text"] != want {
			t.Errorf("%q: %q, want %q", in, r.Activation()["body"].(map[string]any)["text"], want)
		}
	}
}

// bodyRule matches once the request has a body text.
type bodyRule struct{ meta Meta }

func (b *bodyRule) Meta() *Meta { return &b.meta }
func (b *bodyRule) Eval(r *Request, _ Phase) (Tri, error) {
	if r.bodyText != "" {
		return True, nil
	}
	return False, nil
}

// A request the rules judge again (a gRPC call on its first messages)
// counts a rule's hit once: one that hit the first time not again, one
// that hits only on the body then, and on no later turn.
func TestHitsCountedOnce(t *testing.T) {
	body := &bodyRule{Meta{ID: "body", Action: ActionScore, Score: 1, Mode: ModeEnforce, Source: "test"}}
	s := NewRuleSet([]Rule{rule("always", ActionScore, 1, ModeEnforce, True), body}, Thresholds{Tarpit: 50, Block: 80})
	req := &Request{Path: "/x", Headers: map[string]string{}}
	s.Evaluate(req)
	again := req.Snapshot()
	for range 3 {
		again.SetBodyText([]byte("x"), "")
		if d := s.Evaluate(&again); len(d.Matches) != 2 {
			t.Fatalf("judged again: %d matches, want 2", len(d.Matches))
		}
	}
	hits := map[string]uint64{}
	for _, st := range s.Stats() {
		hits[st.ID] = st.Hits
	}
	if hits["always"] != 1 || hits["body"] != 1 {
		t.Fatalf("hits %v, want each once", hits)
	}
	if len(req.counted) != 1 {
		t.Fatalf("the snapshot's counts went into the original's: %v", req.counted)
	}
}

// OnlyRule: the request would have passed but for that one rule.
func TestOnlyRule(t *testing.T) {
	th := Thresholds{Block: 80, Tarpit: 50}
	m := func(id string, a Action, score int, mode Mode) Match {
		return Match{Rule: id, Source: "policy", Mode: mode, Action: a, Score: score}
	}
	fake := m("fake", ActionBlock, 0, ModeEnforce)
	rep := Match{Rule: "reputation", Source: "state", Mode: ModeEnforce, Action: ActionScore, Score: 80}
	overruled := m("other", ActionBlock, 0, ModeEnforce)
	overruled.Overruled = true
	for name, c := range map[string]struct {
		d    Decision
		want bool
	}{
		"alone":                   {Decision{Action: ActionBlock, Reason: "fake", Matches: []Match{fake}}, true},
		"with a few points":       {Decision{Action: ActionBlock, Reason: "fake", Score: 55, Matches: []Match{fake, m("s", ActionScore, 55, ModeEnforce)}}, true},
		"with points for a block": {Decision{Action: ActionBlock, Reason: "fake", Score: 80, Matches: []Match{fake, m("s", ActionScore, 80, ModeEnforce)}}, false},
		"with its reputation":     {Decision{Action: ActionBlock, Reason: "fake", Score: 80, Matches: []Match{rep, fake}}, true},
		"with a shadow rule":      {Decision{Action: ActionBlock, Reason: "fake", Matches: []Match{fake, m("other", ActionBlock, 0, ModeShadow)}}, true},
		"with an overruled one":   {Decision{Action: ActionBlock, Reason: "fake", Matches: []Match{fake, overruled}}, true},
		"with another":            {Decision{Action: ActionBlock, Reason: "fake", Matches: []Match{fake, m("other", ActionChallenge, 0, ModeEnforce)}}, false},
		"decided by another":      {Decision{Action: ActionBlock, Reason: "other", Matches: []Match{m("other", ActionBlock, 0, ModeEnforce), fake}}, false},
		"not blocked":             {Decision{Action: ActionAllow, Reason: "fake"}, false},
	} {
		if got := c.d.OnlyRule("fake", th); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
