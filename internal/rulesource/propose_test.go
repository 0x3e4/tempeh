package rulesource

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

const cartRule = "# from an attack on Sunday\nid: cart\ntitle: Cart probes\nwhen: req.path == \"/cart\"\naction: block\n"

func TestReadProposal(t *testing.T) {
	spec, err := ReadProposal(cartRule)
	if err != nil || spec.ID != "cart" {
		t.Fatalf("%+v, %v", spec, err)
	}
	for name, c := range map[string]struct{ text, why string }{
		"empty":              {"", "does not read"},
		"too long":           {cartRule + "# " + strings.Repeat("x", MaxProposal), "longer"},
		"unknown setting":    {cartRule + "wen: x\n", "does not read"},
		"no id":              {"when: 'true'\naction: block\n", "needs an id"},
		"a path as id":       {strings.Replace(cartRule, "id: cart", "id: ../cart", 1), "needs an id"},
		"an at as id":        {strings.Replace(cartRule, "id: cart", "id: cart@next", 1), "needs an id"},
		"no CEL":             {strings.Replace(cartRule, "req.path ==", "req.pth =", 1), "does not load"},
		"wrapped":            {"rules:\n  - {id: a, when: 'true', action: block}\n", "does not read"},
		"two documents":      {cartRule + "---\nid: other\nwhen: 'true'\naction: block\n", "otherwise"},
		"ends the list":      {cartRule + "--- \n", ""},
		"right to left":      {strings.Replace(cartRule, "Sunday", "Sun\u202eday", 1), "nobody sees"},
		"zero width":         {strings.Replace(cartRule, "/cart", "/ca\u200brt", 1), "nobody sees"},
		"variation selector": {strings.Replace(cartRule, "/cart", "/cart\ufe0f", 1), "nobody sees"},
		"a filler":           {strings.Replace(cartRule, "/cart", "/cart\u3164", 1), "nobody sees"},
		"an empty letter":    {strings.Replace(cartRule, "/cart", "/cart\u2800", 1), "nobody sees"},
		"joins nothing":      {strings.Replace(cartRule, "/cart", "/ca\u034frt", 1), "nobody sees"},
		"a mode others use":  {cartRule + "mode: &m enforce\ntags: [*m]\n", "cannot be written"},
		"carriage return":    {strings.Replace(cartRule, "Sunday\n", "Sunday\rwhen: x\n", 1), "nobody sees"},
		"another newline":    {strings.Replace(cartRule, "Sunday\n", "Sunday\u2028when: x\n", 1), "nobody sees"},
		"not UTF-8":          {strings.Replace(cartRule, "Sunday", "\xff", 1), "UTF-8"},
		"an escape, shown":   {strings.Replace(cartRule, "/cart", `/ca\u200brt`, 1), "ok"},
	} {
		_, err := ReadProposal(c.text)
		switch {
		case c.why == "ok" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.why != "ok" && (err == nil && c.why != "" || err != nil && !strings.Contains(err.Error(), c.why)):
			t.Errorf("%s: %v, want %q", name, err, c.why)
		}
	}
	for text, want := range map[string]string{
		"id: a\nwhen: 'true'\naction: allow\n": "allow", "id: a\nwhen: 'true'\nscore: -5\n": "lowers", cartRule: "",
	} {
		s, err := ReadProposal(text)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(Asks(s), ","); got != want {
			t.Errorf("%s asks for %q", text, got)
		}
	}
}

func TestSameRule(t *testing.T) {
	if !SameRule(cartRule, "id: cart\nmode: shadow\nwhen: req.path == \"/cart\"\naction: block\n") {
		t.Error("the same in another mode and with another title")
	}
	if SameRule(cartRule, strings.Replace(cartRule, "/cart", "/basket", 1)) || SameRule("x", "x") {
		t.Error("not the same")
	}
}

func TestOwnRule(t *testing.T) {
	files := []engine.RuleFile{
		{Path: "/p/default.yaml", Text: "rules:\n  - {id: tempehs, when: 'true', action: block}\n"},
		{Path: "/p/shop.yaml", Text: "rules:\n  # the cart\n  - id: cart\n    when: req.path == \"/cart\"\n    # only this\n    action: block\n  - {id: two, when: 'true', action: block}\n"},
		{Path: "/a/default.yml", Added: true, Text: "rules:\n  - id: default\n    when: 'true'\n    action: block\n"},
		{Path: "/p/anchors.yaml", Text: "rules:\n  - {id: a, when: &w 'true', action: block}\n  - {id: b, when: *w, action: block}\n"},
	}
	got, err := OwnRule(files, "cart")
	if err != nil || got != "id: cart\nwhen: req.path == \"/cart\"\n# only this\naction: block\n" {
		t.Errorf("%q, %v", got, err)
	}
	if _, err := OwnRule(files, "tempehs"); err != ErrNotOwn {
		t.Errorf("the image's: %v", err)
	}
	if _, err := OwnRule(files, "b"); err == nil || !strings.Contains(err.Error(), "anchor") {
		t.Errorf("an anchor: %v", err)
	}
	if ids := OwnRules(files); !slices.Equal(ids, []string{"a", "cart", "default", "two"}) {
		t.Errorf("own: %v", ids)
	}
}

func TestNamed(t *testing.T) {
	got := Named(`req.host == "evil.example.com" && req.headers["x"] == "a.b" && cidr('198.51.100.0/24').containsIP(req.ip) && req.path == "/index.php"`)
	if !slices.Equal(got, []string{"198.51.100.0/24", "evil.example.com"}) {
		t.Error(got)
	}
}

func TestSentRulesRunOnce(t *testing.T) {
	src := source(t, key(t), nil)
	src.URL = "https://hub.example.com" + HubPath
	st := &State{Identity: src.identity(), Settings: src.settings(), Rules: []Rule{{ID: "cart", Pack: AddedPack, YAML: cartRule}, {ID: "other", Pack: AddedPack, YAML: strings.Replace(cartRule, "id: cart", "id: other", 1)}}}
	own := func(text string) []engine.RuleFile {
		return []engine.RuleFile{{Path: "own.yaml", Text: "rules:\n" + item(text)}}
	}
	edited := own(strings.Replace(cartRule, "/cart", "/basket", 1))
	runs := func(id string) bool { return id == "cart" }
	twins := func(st *State, files []engine.RuleFile, loaded func(string) bool) bool {
		return st.Twins(src, files, loaded)[src.ID("cart")] == "cart"
	}
	if twins(st, edited, runs) {
		t.Error("not sent from here, a rule that only has the same name")
	}
	if !twins(st, own(cartRule+"mode: shadow\n"), runs) {
		t.Error("the same rule, whatever is noted: both would count")
	}
	if twins(st, own(cartRule), func(string) bool { return false }) {
		t.Error("deleted here, the hub's still stands back")
	}
	if n := len((&State{Identity: "another", Rules: st.Rules}).Twins(src, own(cartRule), runs)); n != 0 {
		t.Error("another key's")
	}

	now := time.Now()
	st = st.WithSent("cart", Sent{Hash: "h", At: now, State: Waiting})
	if twins(st, edited, runs) {
		t.Error("nobody took it yet: the hub's rule of that name is another")
	}
	next, changed := st.Asked(map[string]Answer{"cart": {Rule: "cart", Hash: "h", State: Taken, At: now}}, runs, now)
	if !changed || next.Sent["cart"].State != Taken || st.Sent["cart"].State != Waiting || next.Open() || !st.Open() {
		t.Errorf("taken: %+v", next.Sent)
	}
	if !twins(next, edited, runs) {
		t.Error("taken from here, then changed there or here: both would count")
	}
	if same, changed := next.Asked(nil, runs, now.Add(90*24*time.Hour)); changed || same.Sent["cart"].State != Taken {
		t.Error("a rule taken is forgotten while it runs here")
	}
	if none, changed := next.Asked(nil, func(string) bool { return false }, now.Add(90*24*time.Hour)); !changed || none.Sent != nil {
		t.Error("a rule taken is kept for good")
	}

	// A later version rejected: the one before still came from here.
	again := next.WithSent("cart", Sent{Hash: "h2", At: now, State: Waiting})
	no, _ := again.Asked(map[string]Answer{"cart": {Rule: "cart", Hash: "h2", State: Rejected, At: now, Note: "too wide"}}, runs, now)
	if s := no.Sent["cart"]; s.State != Rejected || s.Note != "too wide" || !twins(no, edited, runs) {
		t.Errorf("a second version rejected: %+v", s)
	}
	// What the hub says of another version is no answer.
	if s, _ := again.Asked(map[string]Answer{"cart": {Rule: "cart", Hash: "h", State: Rejected, At: now}}, runs, now); s.Sent["cart"].State != Gone {
		t.Errorf("an older version's answer: %+v", s.Sent)
	}
	if lost, _ := st.Asked(nil, runs, now); lost.Sent["cart"].State != Gone {
		t.Errorf("the hub lost it: %+v", lost.Sent)
	}

	// Plans carry it on.
	rel, text := release(5, pack(AddedPack, rule("x", "true", "")))
	if p, _ := Plan(st, src, rel, text, nil, nil); p.Sent["cart"].State != Waiting {
		t.Error("lost with the next release")
	}
}

// What a node sends is read at the hub before anyone looks: it must not
// cost more than a moment, however it is written.
func TestProposalsAreCheapToRead(t *testing.T) {
	nested := func(n int) string { return "size(" + strings.Repeat("[", n) + "1" + strings.Repeat("]", n) + ") == 1" }
	for name, when := range map[string]string{
		"lists in lists": strings.TrimSuffix(strings.Repeat(nested(200)+" || ", 35), " || "),
		"a list grown":   "size([1]" + strings.Repeat(".map(x, [x])", 200) + ") == 1",
		"one of many":    "true || " + nested(40),
	} {
		start := time.Now()
		_, err := ReadProposal("id: slow\naction: block\nwhen: " + when + "\n")
		if err == nil || !strings.Contains(err.Error(), "deeper") {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s: read in %s", name, d)
		}
	}
	if _, err := ReadProposal("id: slow\naction: block\nwhen: 'true'\nrate: {limit: 5, by: 'string(" + nested(40) + ")'}\n"); err == nil || !strings.Contains(err.Error(), "deeper") {
		t.Errorf("in what a rate counts by: %v", err)
	}
	if _, err := ReadProposal("id: fine\naction: block\nwhen: " + nested(20) + "\n"); err != nil {
		t.Error(err)
	}
	var p Proposals
	for range 2 {
		if s, err := p.Read(cartRule); err != nil || s.ID != "cart" || len(p.read) != 1 {
			t.Errorf("%+v, %v, %d read", s, err, len(p.read))
		}
	}
}

func TestCheckNote(t *testing.T) {
	for note, ok := range map[string]bool{"": true, "seen \u26a0\ufe0f on Sunday": true, "a\u202eb": false, strings.Repeat("x", MaxNote+1): false} {
		if err := CheckNote(note); (err == nil) != ok {
			t.Errorf("%q: %v", note, err)
		}
	}
}

func TestProposeToAHub(t *testing.T) {
	var answer func(w http.ResponseWriter, r *http.Request)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, r) }))
	defer srv.Close()
	src := Source{Name: "hub", URL: srv.URL + HubPath, Token: "tempehnode_0123456789"}
	c := srv.Client()
	c.CheckRedirect = Client().CheckRedirect
	send := func() (Answer, error) {
		return Propose(context.Background(), c, src, Proposal{Rule: cartRule, Note: "hi"})
	}
	answer = func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var p Proposal
		if r.URL.Path != InboxPath || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+src.Token ||
			json.Unmarshal(b, &p) != nil || p.Rule != cartRule || p.Note != "hi" {
			t.Errorf("%s %s %v %s", r.Method, r.URL, r.Header, b)
		}
		json.NewEncoder(w).Encode(Answer{Rule: "cart", State: Waiting, Note: "a\nb\u202ec"})
	}
	if a, err := send(); err != nil || a.State != Waiting || a.Note != "a b c" {
		t.Errorf("%+v, %v", a, err)
	}
	for name, c := range map[string]struct {
		code       int
		kind, body string
		why        string
	}{
		"no inbox":        {404, "text/plain", "x", ErrNoInbox.Error()},
		"refused":         {422, "text/plain; charset=utf-8", "the rule\ndoes not \u202eload", "422: the rule does not load"},
		"a page":          {403, "text/html", "<h1>secret</h1>", "HTTP 403"},
		"a redirect":      {302, "text/plain", "", "HTTP 302"},
		"not JSON":        {200, "application/json", "{", "does not read"},
		"another's":       {200, "application/json", `{"rule":"other","state":"waiting"}`, "does not read"},
		"an unknown word": {200, "application/json", `{"rule":"cart","state":"enforced"}`, "does not read"},
	} {
		answer = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", c.kind)
			w.Header().Set("Location", "https://example.com/")
			w.WriteHeader(c.code)
			io.WriteString(w, c.body)
		}
		if _, err := send(); err == nil || !strings.Contains(err.Error(), c.why) || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
	answer = func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"rules":[{"rule":"cart","state":"taken"},{"rule":"../x","state":"taken"},{"rule":"y","state":"?"}]}`)
	}
	if got, err := AskInbox(context.Background(), c, src); err != nil || len(got) != 1 || got["cart"].State != Taken {
		t.Errorf("%+v, %v", got, err)
	}
	for _, s := range []Source{{Name: "a", URL: "https://example.com/release.json", Token: "x"}, {Name: "b", URL: src.URL}} {
		if _, err := Propose(context.Background(), c, s, Proposal{Rule: cartRule}); err == nil {
			t.Errorf("sent to %+v", s)
		}
	}
}

func TestHubPacksStillLoadWhatWasTaken(t *testing.T) {
	// What the hub stores of a rule sent is what it publishes again.
	dir := t.TempDir()
	f := filepath.Join(dir, "cart.yml")
	os.WriteFile(f, []byte("rules:\n"+item(cartRule)), 0o644)
	b, _ := os.ReadFile(f)
	packs, err := HubPacks([]engine.RuleFile{{Path: f, Text: string(b), Added: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	list, err := entries(packs[0])
	if err != nil || len(list) != 1 || !SameRule(list[0].YAML, cartRule) {
		t.Errorf("%+v, %v", list, err)
	}
}
