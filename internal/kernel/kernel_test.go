package kernel

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func opts(t *testing.T) Options {
	o := Options{Table: "tempeh_test", Ports: []uint16{80, 443}, MaxEntries: 4, MaxTTL: time.Hour,
		NeverBlock: []netip.Prefix{pfx("192.0.2.0/24")}}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestPlan(t *testing.T) {
	o := opts(t)
	now := time.Unix(1_700_000_000, 0)
	v4, v6, skipped := o.Plan([]Entry{
		{pfx("198.51.100.0/24"), now.Add(time.Hour)},
		{pfx("198.51.100.7/32"), now.Add(time.Minute)}, // inside the /24: dropped
		{pfx("203.0.113.9/32"), now.Add(10 * time.Minute)},
		{pfx("203.0.113.10/32"), now.Add(-time.Second)},      // expired
		{pfx("192.0.2.5/32"), time.Time{}},                   // protected
		{pfx("127.0.0.1/32"), time.Time{}},                   // loopback, always protected
		{pfx("10.0.0.0/8"), time.Time{}},                     // too broad
		{pfx("2001:db8:1:2::/64"), time.Time{}},              // permanent: capped at MaxTTL
		{pfx("::ffff:203.0.113.20/128"), now.Add(time.Hour)}, // IPv4-mapped
	}, now)
	got := []string{}
	for _, e := range append(v4, v6...) {
		got = append(got, e.prefix.String()+"="+e.timeout.String())
	}
	want := "198.51.100.0/24=1h0m0s 203.0.113.9/32=10m0s 203.0.113.20/32=1h0m0s 2001:db8:1:2::/64=1h0m0s"
	if strings.Join(got, " ") != want {
		t.Errorf("plan:\n got  %s\n want %s", strings.Join(got, " "), want)
	}
	if len(skipped) != 3 {
		t.Errorf("skipped %v", skipped)
	}
}

func TestPlanCap(t *testing.T) {
	o := opts(t)
	now := time.Now()
	var es []Entry
	for i := 0; i < 10; i++ {
		es = append(es, Entry{netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 32), now.Add(time.Hour)})
	}
	v4, _, skipped := o.Plan(es, now)
	if len(v4) != 4 || len(skipped) != 6 {
		t.Errorf("cap: %d kept, %d skipped", len(v4), len(skipped))
	}
}

func TestValidate(t *testing.T) {
	for _, o := range []Options{{}, {Ports: []uint16{0}}, {Ports: []uint16{80}, Table: "x; flush ruleset"}} {
		if err := o.Validate(); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

func TestScript(t *testing.T) {
	o := opts(t)
	now := time.Now()
	es := []Entry{{pfx("198.51.100.7/32"), now.Add(90 * time.Second)}, {pfx("2001:db8::/64"), time.Time{}}}
	full, _ := o.Script(es, now, true)
	for _, want := range []string{
		"table inet tempeh_test {}\ndelete table inet tempeh_test\n",
		"type filter hook prerouting priority -300; policy accept;",
		`ip saddr @v4 meta l4proto { tcp, udp } th dport { 80, 443 } counter drop`,
		`ip6 saddr @v6 meta l4proto { tcp, udp } th dport { 80, 443 } counter drop`,
		"add element inet tempeh_test v4 { 198.51.100.7/32 timeout 90s }",
		"add element inet tempeh_test v6 { 2001:db8::/64 timeout 3600s }",
	} {
		if !strings.Contains(full, want) {
			t.Errorf("full script lacks %q:\n%s", want, full)
		}
	}
	inc, _ := o.Script(es, now, false)
	if !strings.HasPrefix(inc, "flush set inet tempeh_test v4\nflush set inet tempeh_test v6\n") || strings.Contains(inc, "chain") {
		t.Errorf("incremental script:\n%s", inc)
	}
	if empty, _ := o.Script(nil, now, false); strings.Contains(empty, "add element") {
		t.Errorf("empty sets must not produce add element:\n%s", empty)
	}
}

// fakeAPI serves a blocklist that tests can change.
type fakeAPI struct {
	mu      sync.Mutex
	version uint64
	entries []map[string]any
	changed chan struct{}
}

func newFakeAPI() *fakeAPI { return &fakeAPI{version: 1, changed: make(chan struct{})} }

func (f *fakeAPI) set(entries ...map[string]any) {
	f.mu.Lock()
	f.version++
	f.entries = entries
	close(f.changed)
	f.changed = make(chan struct{})
	f.mu.Unlock()
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(401)
		return
	}
	f.mu.Lock()
	v, ch := f.version, f.changed
	f.mu.Unlock()
	if r.URL.Query().Get("since") == "1" || r.URL.Query().Get("since") == jsonNum(v) {
		select {
		case <-ch:
		case <-time.After(200 * time.Millisecond):
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	json.NewEncoder(w).Encode(map[string]any{"version": f.version, "entries": f.entries})
}

func jsonNum(v uint64) string { b, _ := json.Marshal(v); return string(b) }

type recorder struct {
	mu      sync.Mutex
	scripts []string
}

func (r *recorder) apply(_ context.Context, s string) error {
	r.mu.Lock()
	r.scripts = append(r.scripts, s)
	r.mu.Unlock()
	return nil
}

func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.scripts...)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEnforcerLoop(t *testing.T) {
	api := newFakeAPI()
	srv := httptest.NewServer(api)
	defer srv.Close()
	rec := &recorder{}
	e := &Enforcer{Opt: opts(t), URL: srv.URL, Token: "tok", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		MinInterval: 50 * time.Millisecond, apply: rec.apply}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()

	waitFor(t, func() bool { return len(rec.all()) == 1 })
	if !strings.Contains(rec.all()[0], "chain prerouting") {
		t.Fatal("first apply must create the table")
	}
	api.set(map[string]any{"prefix": "198.51.100.7/32", "expires": time.Now().Add(time.Hour)})
	waitFor(t, func() bool { return len(rec.all()) == 2 })
	if s := rec.all()[1]; strings.Contains(s, "chain") || !strings.Contains(s, "198.51.100.7/32") {
		t.Errorf("update should only replace set contents:\n%s", s)
	}
	cancel()
	<-done
	all := rec.all()
	if last := all[len(all)-1]; !strings.Contains(last, "delete table inet tempeh_test") || strings.Contains(last, "chain") {
		t.Errorf("shutdown should delete the table, got:\n%s", last)
	}
}

// TestRealNFT applies a script with the real nft binary when running as
// root with nftables available (it creates and deletes its own table).
func TestRealNFT(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	if err := exec.Command("nft", "list", "tables").Run(); err != nil {
		t.Skip("nft not usable here (needs CAP_NET_ADMIN)")
	}
	o := opts(t)
	e := &Enforcer{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	e.init()
	now := time.Now()
	es := []Entry{{pfx("198.51.100.7/32"), now.Add(time.Minute)}, {pfx("203.0.113.0/24"), time.Time{}}, {pfx("2001:db8::/64"), time.Time{}}}
	defer e.runNFT(context.Background(), o.DeleteScript())
	for _, full := range []bool{true, false, false} {
		s, _ := o.Script(es, now, full)
		if err := e.runNFT(context.Background(), s); err != nil {
			t.Fatalf("full=%v: %v\n%s", full, err, s)
		}
	}
	out, err := exec.Command("nft", "list", "table", "inet", o.Table).CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"198.51.100.7", "203.0.113.0/24", "2001:db8::/64", "priority raw", "th dport { 80, 443 }"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
}

// Regression: an update touches only the elements that changed.
func TestUpdateIsIncremental(t *testing.T) {
	o := opts(t)
	o.MaxEntries = 100
	now := time.Unix(1_700_000_000, 0)
	keep, gone, grow := pfx("198.51.100.1/32"), pfx("198.51.100.2/32"), pfx("2001:db8::/64")
	prev := Applied{keep: now.Add(10 * time.Minute), gone: now.Add(10 * time.Minute), grow: now.Add(10 * time.Minute)}
	entries := []Entry{
		{keep, now.Add(10 * time.Minute)},
		{grow, now.Add(40 * time.Minute)},           // extended: refresh
		{pfx("203.0.113.7/32"), now.Add(time.Hour)}, // new
	}
	script, next, _ := o.Update(prev, entries, now)
	want := "delete element inet tempeh_test v4 { 198.51.100.2/32 }\n" +
		"delete element inet tempeh_test v6 { 2001:db8::/64 }\n" +
		"add element inet tempeh_test v4 { 203.0.113.7/32 timeout 3600s }\n" +
		"add element inet tempeh_test v6 { 2001:db8::/64 timeout 2400s }\n"
	if script != want {
		t.Errorf("script:\n%s\nwant:\n%s", script, want)
	}
	if len(next) != 3 || next[keep] != prev[keep] {
		t.Errorf("next state %v", next)
	}
	if s, _, _ := o.Update(next, entries, now.Add(time.Second)); s != "" {
		t.Errorf("no change should produce an empty script, got:\n%s", s)
	}
	// Already expired in the kernel: re-add, never delete (that would fail).
	s, _, _ := o.Update(Applied{keep: now.Add(time.Second)}, entries[:1], now)
	if strings.Contains(s, "delete") || !strings.Contains(s, "add element") {
		t.Errorf("near-expired entry handled wrong:\n%s", s)
	}
}

// With the real nft: a single change to a large set is cheap, and a failed
// incremental update (state changed behind our back) is healed by a full
// rebuild.
func TestRealNFTIncremental(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	if err := exec.Command("nft", "list", "tables").Run(); err != nil {
		t.Skip("nft not usable here (needs CAP_NET_ADMIN)")
	}
	o := Options{Table: "tempeh_incr_test", Ports: []uint16{80}, MaxEntries: 100_000}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var es []Entry
	for i := 0; i < 50_000; i++ {
		a := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i >> 16), byte(i >> 8), byte(i)})
		es = append(es, Entry{netip.PrefixFrom(a, 64), now.Add(10 * time.Minute)})
	}
	var applied []string
	e := &Enforcer{Opt: o, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	e.init()
	real := e.apply
	e.apply = func(ctx context.Context, s string) error { applied = append(applied, s); return real(ctx, s) }
	ctx := context.Background()
	defer e.runNFT(ctx, o.DeleteScript())

	if err := e.sync(ctx, es, 1, true); err != nil {
		t.Fatal(err)
	}
	es = append(es, Entry{pfx("203.0.113.9/32"), now.Add(time.Hour)})
	fullCost := e.lastCost
	if err := e.sync(ctx, es, 1, false); err != nil {
		t.Fatal(err)
	}
	t.Logf("50k entries: full apply %v, one-element update %v, pace %v", fullCost, e.lastCost, e.pace())
	if e.pace() < 3*e.lastCost {
		t.Error("pacing does not follow the apply cost")
	}
	if last := applied[len(applied)-1]; strings.Count(last, "\n") != 1 || !strings.Contains(last, "203.0.113.9") {
		t.Errorf("incremental script:\n%.300s", last)
	}

	// Someone deletes our element; removing it from the list then fails
	// (element does not exist), and the next sync rebuilds everything.
	exec.Command("nft", "delete", "element", "inet", o.Table, "v4", "{ 203.0.113.9 }").Run()
	if err := e.sync(ctx, es[:len(es)-1], 1, false); err == nil {
		t.Fatal("expected the incremental update to fail")
	}
	if err := e.sync(ctx, es[:len(es)-1], 1, true); err != nil {
		t.Fatalf("full rebuild after failure: %v", err)
	}
	out, _ := exec.Command("nft", "list", "set", "inet", o.Table, "v4").CombinedOutput()
	if strings.Contains(string(out), "203.0.113.9") {
		t.Error("removed entry still present")
	}
}

// The enforcer paces itself by what nft costs, so churn cannot monopolize
// a core.
func TestPacing(t *testing.T) {
	e := &Enforcer{MinInterval: time.Second}
	if e.pace() != time.Second {
		t.Fatal("cheap applies: MinInterval")
	}
	e.lastCost = 800 * time.Millisecond
	if e.pace() != 2400*time.Millisecond {
		t.Fatalf("pace = %v, want 2.4s", e.pace())
	}
}

// With several workers, a range is blocked while any of them blocks it.
func TestEnforcerWorkers(t *testing.T) {
	a, b := newFakeAPI(), newFakeAPI()
	sa, sb := httptest.NewServer(a), httptest.NewServer(b)
	defer sa.Close()
	defer sb.Close()
	soon, later := time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
	a.set(map[string]any{"prefix": "198.51.100.7/32", "expires": soon})
	b.set(map[string]any{"prefix": "198.51.100.7/32", "expires": later}, map[string]any{"prefix": "203.0.113.0/24", "expires": soon})

	rec := &recorder{}
	e := &Enforcer{Opt: opts(t), URL: sa.URL + ", " + sb.URL, Token: "tok", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		MinInterval: 50 * time.Millisecond, apply: rec.apply}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	all := func() string { return strings.Join(rec.all(), "") }
	waitFor(t, func() bool {
		return strings.Contains(all(), "198.51.100.7") && strings.Contains(all(), "203.0.113.0/24")
	})
	n := len(rec.all())
	b.set()
	waitFor(t, func() bool { return len(rec.all()) > n })
	if s := strings.Join(rec.all()[n:], ""); !strings.Contains(s, "delete element") || !strings.Contains(s, "203.0.113.0/24") ||
		strings.Contains(s, "198.51.100.7") {
		t.Errorf("only b's range should go, a still blocks 198.51.100.7:\n%s", s)
	}
}

func TestMerge(t *testing.T) {
	now := time.Now()
	p := netip.MustParsePrefix("198.51.100.7/32")
	q := netip.MustParsePrefix("203.0.113.0/24")
	var mu sync.Mutex
	sources := []*source{
		{at: now, entries: []Entry{{p, now.Add(time.Hour)}, {q, now.Add(time.Hour)}}},
		// permanent wins
		{at: now, entries: []Entry{{p, time.Time{}}}},
		// not heard from for too long
		{at: now.Add(-time.Hour), entries: []Entry{{netip.MustParsePrefix("192.0.2.1/32"), now.Add(time.Hour)}}},
		// never reached
		{},
	}
	entries, live := merge(sources, &mu, now)
	if live != 2 || len(entries) != 2 || entries[0].Prefix != p || !entries[0].Expires.IsZero() || entries[1].Prefix != q {
		t.Fatalf("live %d, entries %v", live, entries)
	}
}
