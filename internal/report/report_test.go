package report

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

type got struct {
	mu    sync.Mutex
	forms []url.Values
	keys  []string
}

func (g *got) n() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.forms)
}

func fakeAbuseIPDB(t *testing.T, answer func(n int) (int, http.Header, string)) (*httptest.Server, *got) {
	t.Helper()
	g := &got{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f, _ := url.ParseQuery(string(b))
		g.mu.Lock()
		g.forms = append(g.forms, f)
		g.keys = append(g.keys, r.Header.Get("Key"))
		n := len(g.forms)
		g.mu.Unlock()
		status, h, body := answer(n)
		for k, v := range h {
			w.Header()[k] = v
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, g
}

func blocked(rule string, report []string, mode engine.Mode) *engine.Decision {
	return &engine.Decision{Action: engine.ActionBlock, Matches: []engine.Match{
		{Rule: "scored", Mode: engine.ModeEnforce, Action: engine.ActionScore, Report: []string{"hacking"}},
		{Rule: rule, Title: "Probing for secrets\n/.env?token=abc", Source: "policy", Phase: "request", Mode: mode, Action: engine.ActionBlock, Report: report},
	}}
}

func ok(context.Context, netip.Addr) (string, error) { return "", nil }

// wait runs until n outcomes are kept.
func wait(t *testing.T, r *Reporter, n int) []Outcome {
	t.Helper()
	for range 300 {
		if st := r.Status(); len(st.Recent) >= n {
			return st.Recent
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %d outcomes: %+v", n, r.Status())
	return nil
}

func run(t *testing.T, r *Reporter) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go r.Run(ctx)
}

// A block by an enforced rule that names its categories is reported with
// the rule's title and the time, nothing of the request, AbuseIPDB's key in
// its header; a dry run sends nothing.
func TestReport(t *testing.T) {
	srv, g := fakeAbuseIPDB(t, func(int) (int, http.Header, string) {
		return 200, nil, `{"data":{"ipAddress":"203.0.113.8","abuseConfidenceScore":52}}`
	})
	opt := Options{Enabled: true, DryRun: true, DailyLimit: 5, Key: "k1", Endpoint: srv.URL, Comment: "contact: abuse@example.com"}
	r := New(opt, nil, ok, nil, nil)
	run(t, r)
	at := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	r.Consider(netip.MustParseAddr("203.0.113.7"), blocked("sensitive-files", []string{"web_app_attack"}, engine.ModeEnforce), at)
	if o := wait(t, r, 1)[0]; o.Result != "dry_run" || o.Rule != "sensitive-files" || o.Categories[0] != "web_app_attack" || strings.Contains(o.Detail, "\n") {
		t.Fatalf("dry run: %+v", o)
	}
	if g.n() != 0 {
		t.Fatal("a dry run sent a report")
	}

	opt.DryRun = false
	r.Configure(opt)
	r.Consider(netip.MustParseAddr("203.0.113.8"), blocked("sensitive-files", []string{"web_app_attack", "hacking"}, engine.ModeEnforce), at)
	if o := wait(t, r, 2)[0]; o.Result != "reported" || o.Score != 52 {
		t.Fatalf("report: %+v", o)
	}
	g.mu.Lock()
	f, key := g.forms[0], g.keys[0]
	g.mu.Unlock()
	if f.Get("ip") != "203.0.113.8" || f.Get("categories") != "15,21" || f.Get("timestamp") != "2026-11-20T08:00:00Z" || key != "k1" {
		t.Errorf("form %v, key %q", f, key)
	}
	if c := f.Get("comment"); c != "Probing for secrets /.env?token=abc: request blocked by a self-hosted web application gateway (tempeh). contact: abuse@example.com" {
		t.Errorf("comment %q", c)
	}
}

// Not reported: a shadow block, a rule on a third party's word, a rule
// that names nothing; a second block of the address within the cooldown is
// not even queued.
func TestWhatIsNotReported(t *testing.T) {
	r := New(Options{Enabled: true, DryRun: true, DailyLimit: 5}, nil, ok, nil, nil)
	addr := netip.MustParseAddr("203.0.113.9")
	r.Consider(addr, blocked("x", []string{"web_app_attack"}, engine.ModeShadow), time.Now())
	r.Consider(addr, blocked("x", nil, engine.ModeEnforce), time.Now())
	tp := blocked("abuseipdb-block", []string{"web_app_attack"}, engine.ModeEnforce)
	tp.Matches[1].ThirdParty = true
	r.Consider(addr, tp, time.Now())
	if len(r.queue) != 0 {
		t.Fatalf("%d queued", len(r.queue))
	}
	r.Consider(addr, blocked("x", []string{"web_app_attack"}, engine.ModeEnforce), time.Now())
	r.Consider(addr, blocked("x", []string{"web_app_attack"}, engine.ModeEnforce), time.Now())
	if len(r.queue) != 1 {
		t.Fatalf("%d queued: the cooldown let the second through", len(r.queue))
	}
	// tempeh.yaml's mapping goes over the rule's own: [] reports none, a
	// pattern and a tag take others.
	r.Configure(Options{Enabled: true, Rules: map[string][]int{"x": {}, "sigma-*": {21}, "tag:attack.t1190": {15}}})
	if c, _ := r.Categories(&engine.Match{Rule: "x", Report: []string{"hacking"}}); len(c) != 0 {
		t.Errorf("x: %v", c)
	}
	if c, _ := r.Categories(&engine.Match{Rule: "sigma-web-1"}); len(c) != 1 || c[0] != 21 {
		t.Errorf("pattern: %v", c)
	}
	if c, _ := r.Categories(&engine.Match{Rule: "abc", Tags: []string{"attack.T1190"}}); len(c) != 1 || c[0] != 15 {
		t.Errorf("tag: %v", c)
	}
}

// The check before a report leaves the address out, as does a failed
// check; AbuseIPDB's duplicate is no failure; its 429 pauses reporting.
func TestReportLimits(t *testing.T) {
	srv, g := fakeAbuseIPDB(t, func(n int) (int, http.Header, string) {
		if n == 1 {
			return 429, nil, `{"errors":[{"detail":"You can only report the same IP address (203.0.113.20) once in 15 minutes.","status":429}]}`
		}
		return 429, http.Header{"Retry-After": {"600"}}, `{"errors":[{"detail":"Daily rate limit of 1000 requests exceeded for this endpoint.","status":429}]}`
	})
	check := func(_ context.Context, a netip.Addr) (string, error) {
		switch a.String() {
		case "203.0.113.10":
			return "a content delivery network's address: many clients share it", nil
		case "203.0.113.11":
			return "", errors.New("lookup failed for k2 now")
		}
		return "", nil
	}
	r := New(Options{Enabled: true, DailyLimit: 10, Key: "k2", Endpoint: srv.URL}, nil, check, nil, nil)
	run(t, r)
	for i, ip := range []string{"203.0.113.10", "203.0.113.11", "203.0.113.20", "203.0.113.21"} {
		r.Consider(netip.MustParseAddr(ip), blocked("x", []string{"web_app_attack"}, engine.ModeEnforce), time.Now())
		wait(t, r, i+1)
	}
	out := r.Status().Recent // newest first
	if out[3].Result != "skipped" || !strings.Contains(out[3].Detail, "content delivery") {
		t.Errorf("CDN: %+v", out[3])
	}
	if out[2].Result != "skipped" || !strings.Contains(out[2].Detail, "check") || strings.Contains(out[2].Detail, "k2") {
		t.Errorf("check failed: %+v", out[2])
	}
	if out[1].Result != "skipped" || !strings.Contains(out[1].Detail, "15 minutes") {
		t.Errorf("duplicate: %+v", out[1])
	}
	if out[0].Result != "failed" || r.Status().PausedUntil.IsZero() {
		t.Errorf("429: %+v %+v", out[0], r.Status())
	}
	// Paused: not even queued, so no check is spent on it.
	r.Consider(netip.MustParseAddr("203.0.113.22"), blocked("x", []string{"web_app_attack"}, engine.ModeEnforce), time.Now())
	if len(r.queue) != 0 || g.n() != 2 {
		t.Errorf("while paused: %d queued, %d sent", len(r.queue), g.n())
	}
	// Another key, another allowance.
	r.Configure(Options{Enabled: true, DailyLimit: 10, Key: "k3", Endpoint: srv.URL})
	if !r.Status().PausedUntil.IsZero() {
		t.Error("the pause outlived the key")
	}
}

// The day's limit: past it, nothing more is queued that day, so no check
// is spent on an address that would not be reported.
func TestDailyLimit(t *testing.T) {
	srv, g := fakeAbuseIPDB(t, func(int) (int, http.Header, string) { return 200, nil, `{"data":{"abuseConfidenceScore":1}}` })
	var checks atomic.Int64
	check := func(context.Context, netip.Addr) (string, error) { checks.Add(1); return "", nil }
	r := New(Options{Enabled: true, DailyLimit: 1, Key: "k", Endpoint: srv.URL}, nil, check, nil, nil)
	run(t, r)
	r.Consider(netip.MustParseAddr("203.0.113.30"), blocked("x", []string{"hacking"}, engine.ModeEnforce), time.Now())
	wait(t, r, 1)
	r.Consider(netip.MustParseAddr("203.0.113.31"), blocked("x", []string{"hacking"}, engine.ModeEnforce), time.Now())
	time.Sleep(100 * time.Millisecond)
	if len(r.Status().Recent) != 1 || g.n() != 1 || checks.Load() != 1 || !r.Status().Full {
		t.Fatalf("past the limit: %+v, %d sent, %d checks", r.Status(), g.n(), checks.Load())
	}
}

// Never queued: a rule that only failed to evaluate (fail_open: false), a
// match tempeh adds of its limits, whose title holds the client's words;
// tempeh.yaml's [] wins over any pattern or tag that fits too; a dry run's
// cooldown does not hold back the first real report.
func TestNeverQueued(t *testing.T) {
	r := New(Options{Enabled: true, DryRun: true, DailyLimit: 5, Rules: map[string][]int{"*": {21}}}, nil, ok, nil, nil)
	errored := blocked("x", []string{"web_app_attack"}, engine.ModeEnforce)
	errored.Matches[1].Errored = true
	r.Consider(netip.MustParseAddr("203.0.113.50"), errored, time.Now())
	limit := &engine.Decision{Action: engine.ActionBlock, Matches: []engine.Match{{Rule: "mcp.origin", Title: "Origin \"evil\" not allowed",
		Source: "mcp", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Phase: "request"}}}
	r.Consider(netip.MustParseAddr("203.0.113.51"), limit, time.Now())
	if len(r.queue) != 0 {
		t.Fatalf("%d queued", len(r.queue))
	}
	for range 20 { // map order would show itself in a few rounds
		r.Configure(Options{Enabled: true, Rules: map[string][]int{"sigma-*": {21}, "tag:quiet": {}, "sigma-web-*": {16}}})
		if c, from := r.Categories(&engine.Match{Rule: "sigma-web-1", Tags: []string{"quiet"}}); len(c) != 0 || from != "tempeh.yaml" {
			t.Fatalf("[] lost to a pattern: %v", c)
		}
		if c, _ := r.Categories(&engine.Match{Rule: "sigma-web-1"}); len(c) != 1 || c[0] != 16 {
			t.Fatalf("not the most specific pattern: %v", c)
		}
	}
	r.Configure(Options{Enabled: true, DryRun: true, DailyLimit: 5})
	addr := netip.MustParseAddr("203.0.113.52")
	r.Consider(addr, blocked("x", []string{"hacking"}, engine.ModeEnforce), time.Now())
	r.Configure(Options{Enabled: true, DailyLimit: 5})
	r.Consider(addr, blocked("x", []string{"hacking"}, engine.ModeEnforce), time.Now())
	if len(r.queue) != 2 {
		t.Errorf("%d queued: the dry run's cooldown held the real report back", len(r.queue))
	}
}

// What a report says is one line of plain text.
func TestComment(t *testing.T) {
	c := Comment("A\x1b[31m‮rule\r\nX", "id", "extra\tline")
	if strings.ContainsAny(c, "\x1b\r\n\t‮") || !strings.HasPrefix(c, "A [31m rule X:") {
		t.Errorf("%q", c)
	}
	if Comment("", "rule-id", "") != "rule-id: request blocked by a self-hosted web application gateway (tempeh)" {
		t.Error(Comment("", "rule-id", ""))
	}
	if _, err := ParseCategories([]string{"web_app_attack", "21", "nope"}); err == nil {
		t.Error("an unknown category")
	}
	if c, _ := ParseCategories([]string{"Hacking", "21", "web_app_attack"}); len(c) != 2 || c[0] != 15 {
		t.Errorf("%v", c)
	}
}

// A report by hand goes with reports off and in a dry run, outside the
// daily limit, after the check unless anyway; the address then counts as
// reported, so no automatic report follows within the cooldown.
func TestByHand(t *testing.T) {
	srv, g := fakeAbuseIPDB(t, func(n int) (int, http.Header, string) {
		if n == 3 {
			return 429, nil, `{"errors":[{"detail":"You can only report the same IP address (` + "`203.0.113.9`" + `) once in 15 minutes.","status":429}]}`
		}
		return 200, nil, `{"data":{"abuseConfidenceScore":77}}`
	})
	cdn := func(_ context.Context, a netip.Addr) (string, error) {
		if a == netip.MustParseAddr("203.0.113.9") {
			return "a content delivery network's address: many clients share it", nil
		}
		return "", nil
	}
	r := New(Options{Enabled: false, DryRun: true, DailyLimit: 0, Key: "k", Endpoint: srv.URL, Comment: "contact: abuse@example.com"}, nil, cdn, nil, nil)
	run(t, r)
	ctx := context.Background()
	if _, err := r.ByHand(ctx, netip.MustParseAddr("203.0.113.8"), nil, "", false); err == nil {
		t.Fatal("no category")
	}
	out, err := r.ByHand(ctx, netip.MustParseAddr("::ffff:203.0.113.8"), []int{21, 15}, "Scanned\nfor /wp-admin", false)
	if err != nil || out.Result != "reported" || out.Score != 77 || !out.ByHand || out.IP != "203.0.113.8" {
		t.Fatalf("by hand: %+v %v", out, err)
	}
	g.mu.Lock()
	f := g.forms[0]
	g.mu.Unlock()
	if f.Get("categories") != "21,15" || f.Get("comment") != "Scanned for /wp-admin: reported by hand from a self-hosted web application gateway (tempeh). contact: abuse@example.com" {
		t.Errorf("form %v", f)
	}
	var ce *CheckError
	if _, err := r.ByHand(ctx, netip.MustParseAddr("203.0.113.9"), []int{21}, "", false); !errors.As(err, &ce) || !strings.Contains(ce.Why, "content delivery") || g.n() != 1 {
		t.Fatalf("over the check: %v, sent %d", err, g.n())
	}
	if out, err := r.ByHand(ctx, netip.MustParseAddr("203.0.113.9"), []int{21}, "", true); err != nil || out.Result != "reported" {
		t.Fatalf("anyway: %+v %v", out, err)
	}
	if out, err := r.ByHand(ctx, netip.MustParseAddr("203.0.113.9"), []int{21}, "", true); !errors.Is(err, ErrDuplicate) || out.Result != "skipped" {
		t.Fatalf("within 15 minutes: %+v %v", out, err)
	}
	// Counted apart from the automatic reports, whose figures go with the
	// day's limit.
	if st := r.Status(); len(st.Recent) != 3 || st.ByHand != 2 || st.Reported != 0 || st.Skipped != 0 || !st.Recent[0].ByHand {
		t.Errorf("status %+v", st)
	}

	// Reported by hand: the automatic report of its next block waits for
	// the cooldown.
	r2 := New(Options{Enabled: true, DryRun: false, DailyLimit: 10, Key: "k", Endpoint: srv.URL}, nil, ok, nil, nil)
	run(t, r2)
	if _, err := r2.ByHand(ctx, netip.MustParseAddr("203.0.113.10"), []int{21}, "", false); err != nil {
		t.Fatal(err)
	}
	r2.Consider(netip.MustParseAddr("203.0.113.10"), blocked("sensitive-files", []string{"web_app_attack"}, engine.ModeEnforce), time.Now())
	time.Sleep(50 * time.Millisecond)
	if st := r2.Status(); len(st.Recent) != 1 {
		t.Errorf("reported again: %+v", st.Recent)
	}

	// Also after the dry run is turned off, which starts the automatic
	// reports' cooldown afresh (without Redis).
	r3 := New(Options{Enabled: true, DryRun: true, DailyLimit: 10, Key: "k", Endpoint: srv.URL}, nil, ok, nil, nil)
	run(t, r3)
	if _, err := r3.ByHand(ctx, netip.MustParseAddr("203.0.113.11"), []int{21}, "", false); err != nil {
		t.Fatal(err)
	}
	r3.Configure(Options{Enabled: true, DryRun: false, DailyLimit: 10, Key: "k", Endpoint: srv.URL})
	r3.Consider(netip.MustParseAddr("203.0.113.11"), blocked("sensitive-files", []string{"web_app_attack"}, engine.ModeEnforce), time.Now())
	time.Sleep(50 * time.Millisecond)
	if st := r3.Status(); len(st.Recent) != 1 {
		t.Errorf("reported again after the dry run: %+v", st.Recent)
	}
}

// What a report by hand says, the operator's text in plain one line.
// fakeLatest is the workers' list in Redis, which another worker writes to
// as well; down: Redis does not answer.
type fakeLatest struct {
	mu   sync.Mutex
	list []string
	down bool
}

func (f *fakeLatest) Incr(context.Context, string, time.Duration) (int64, error) { return 1, nil }
func (f *fakeLatest) Node() string                                               { return "a" }
func (f *fakeLatest) Push(_ context.Context, name, v string, keep int, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down || name != latestName {
		return errors.New("down")
	}
	f.list = append([]string{v}, f.list...)
	f.list = f.list[:min(len(f.list), keep)]
	return nil
}
func (f *fakeLatest) List(_ context.Context, _ string, n int) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errors.New("down")
	}
	return f.list[:min(len(f.list), n)], nil
}

func TestLatestOfAllWorkers(t *testing.T) {
	srv, _ := fakeAbuseIPDB(t, func(int) (int, http.Header, string) { return 200, nil, `{"data":{"abuseConfidenceScore":90}}` })
	f := &fakeLatest{}
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	r := New(Options{Key: "k", Endpoint: srv.URL}, f, ok, nil, nil)
	r.SetNow(func() time.Time { return now })
	ctx := context.Background()
	// Another worker reported a minute later than this one will; its list
	// entry is all this worker knows of it.
	f.list = []string{`{"at":"2026-11-30T12:01:00Z","ip":"198.51.100.1","rule":"sensitive-files","categories":["web_app_attack"],"result":"reported","score":100,"node":"b"}`, `not json`}
	if _, err := r.ByHand(ctx, netip.MustParseAddr("203.0.113.1"), []int{21}, "", false); err != nil {
		t.Fatal(err)
	}
	got := r.Latest(ctx)
	if len(got) != 2 || got[0].Node != "b" || got[1].Node != "a" || got[1].IP != "203.0.113.1" {
		t.Fatalf("both workers', newest first, each once: %+v", got)
	}
	if st := r.Status(); len(st.Recent) != 1 || st.Recent[0].Node != "a" {
		t.Errorf("Status keeps this worker's: %+v", st.Recent)
	}
	// Redis gone for a report: it is listed from memory once Redis is back.
	f.mu.Lock()
	f.down = true
	f.mu.Unlock()
	now = now.Add(2 * time.Minute)
	if _, err := r.ByHand(ctx, netip.MustParseAddr("203.0.113.2"), []int{21}, "", false); err != nil {
		t.Fatal(err)
	}
	if got := r.Latest(ctx); len(got) != 2 || got[0].IP != "203.0.113.2" || got[1].IP != "203.0.113.1" {
		t.Errorf("Redis down: this worker's: %+v", got)
	}
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	if got := r.Latest(ctx); len(got) != 3 || got[0].IP != "203.0.113.2" || got[1].Node != "b" {
		t.Errorf("Redis back: the list and what missed it: %+v", got)
	}
	if got := New(Options{}, nil, ok, nil, nil).Latest(ctx); got == nil || len(got) != 0 {
		t.Errorf("without Redis or outcomes: %+v", got)
	}
}

func TestByHandComment(t *testing.T) {
	if c := ByHandComment("", ""); c != "Reported by hand from a self-hosted web application gateway (tempeh)" {
		t.Error(c)
	}
	if c := ByHandComment("a\x1b‮b", "x"); strings.ContainsAny(c, "\x1b‮") || !strings.HasSuffix(c, "(tempeh). x") {
		t.Errorf("%q", c)
	}
	// 300 characters, not bytes: a line with umlauts is kept whole.
	if c := ByHandComment(strings.Repeat("ü", 300), ""); !strings.HasPrefix(c, strings.Repeat("ü", 300)+":") {
		t.Errorf("cut: %q", c[:40])
	}
}

// Fits: an id, a pattern, a tag (in any case).
func TestFits(t *testing.T) {
	for _, c := range []struct {
		key, rule string
		tags      []string
		want      bool
	}{
		{"sensitive-files", "sensitive-files", nil, true},
		{"sensitive-*", "sensitive-files", nil, true},
		{"sigma-*", "sensitive-files", nil, false},
		{"tag:attack.T1190", "x", []string{"attack.t1190"}, true},
		{"tag:attack.t1190", "tag:attack.t1190", nil, false},
	} {
		if Fits(c.key, c.rule, c.tags) != c.want {
			t.Errorf("%+v", c)
		}
	}
}
