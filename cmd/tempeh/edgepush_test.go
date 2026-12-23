package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/redis"
	"github.com/0x3e4/tempeh/internal/state"
)

func checkEdgeShared(t *testing.T, a, b edgepush.Shared) {
	t.Helper()
	ctx := context.Background()
	if data, err := a.Load(ctx); err != nil || len(data) != 0 {
		t.Fatalf("before any look: %q, %v", data, err)
	}
	if err := a.Save(ctx, []byte(`{"list":"x"}`)); err != nil {
		t.Fatal(err)
	}
	if data, err := b.Load(ctx); err != nil || string(data) != `{"list":"x"}` {
		t.Fatalf("the other worker: %q, %v", data, err)
	}
	leads := func(s edgepush.Shared, want bool) {
		t.Helper()
		now := time.Now()
		until, err := s.Lead(ctx)
		if err != nil || until.IsZero() == want || want && (until.Before(now.Add(time.Minute)) || until.After(now.Add(edgeLease))) {
			t.Fatalf("leads until %v, %v; want %v", until, err, want)
		}
		if free, err := b.Free(ctx); err != nil || free {
			t.Fatalf("nobody leads: %v, %v", free, err)
		}
	}
	if free, err := b.Free(ctx); err != nil || !free {
		t.Fatalf("before any lead: %v, %v", free, err)
	}
	leads(a, true)
	leads(b, false)
	leads(a, true) // renewed
	b.Yield()      // not b's to give up
	leads(b, false)
	a.Yield()
	a.Yield()
	if free, err := a.Free(ctx); err != nil || !free {
		t.Fatalf("given up: %v, %v", free, err)
	}
	leads(b, true)
	leads(a, false)
	b.Yield()
}

func TestEdgeSharedFiles(t *testing.T) {
	cfg := &config.Config{}
	if s := newEdgeShared(cfg, nil); s != nil {
		t.Fatal("nothing to share, and shared")
	}
	cfg.State.BansFile = filepath.Join(t.TempDir(), "bans.json")
	checkEdgeShared(t, newEdgeShared(cfg, nil), newEdgeShared(cfg, nil))
	// A directory gone is an error, not another worker's lead.
	cfg.State.BansFile = filepath.Join(t.TempDir(), "gone", "bans.json")
	if until, err := newEdgeShared(cfg, nil).Lead(context.Background()); err == nil || !until.IsZero() {
		t.Fatalf("with no directory: %v, %v", until, err)
	}
}

func TestEdgeSharedRedis(t *testing.T) {
	addr := os.Getenv("TEMPEH_TEST_REDIS")
	if addr == "" {
		t.Skip("TEMPEH_TEST_REDIS is not set (redis://host:6379)")
	}
	b := make([]byte, 4)
	rand.Read(b)
	var both []edgepush.Shared
	for _, n := range []string{"a", "b"} {
		cl, err := cluster.New(cluster.Options{Redis: redis.Options{URL: addr}, Prefix: "test-" + hex.EncodeToString(b), Node: n, Sync: 200 * time.Millisecond, Version: "test"}, nil)
		if err != nil || !cl.Up() {
			t.Fatal("redis is down", err)
		}
		both = append(both, newEdgeShared(&config.Config{}, cl))
	}
	checkEdgeShared(t, both[0], both[1])
}

// An address of the list's stays out of the log for as long as tempeh runs
// with pseudonyms, whatever a reload says.
func TestEdgeOptions(t *testing.T) {
	keep, pseudonyms := config.Default(), config.Default()
	keep.EdgePush.Mode = edgepush.ModeDryRun
	pseudonyms.Privacy.Addresses = "pseudonymize"
	if o := edgeOptions(keep, pseudonyms); !o.NoAddress || !o.On() {
		t.Errorf("%+v", o)
	}
	if o := edgeOptions(pseudonyms, keep); o.NoAddress || o.On() {
		t.Errorf("%+v", o)
	}
	// Nor is anything written with no place to write down what is tempeh's: a
	// reload that names one does not make it.
	on := config.Default()
	on.EdgePush.Mode, on.State.BansFile = edgepush.ModeOn, "bans.json"
	redis := config.Default()
	redis.Cluster.Redis.URL = "redis://redis.example.com:6379"
	for _, c := range []struct {
		start *config.Config
		want  string
	}{{config.Default(), edgepush.ModeDryRun}, {on, edgepush.ModeOn}, {redis, edgepush.ModeOn}} {
		if o := edgeOptions(on, c.start); o.Mode != c.want {
			t.Errorf("%q, want %q", o.Mode, c.want)
		}
	}
}

func TestLogEdgePush(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	off, on := &config.Config{}, &config.Config{}
	on.EdgePush.Mode = edgepush.ModeDryRun
	on.EdgePush.Cloudflare.Token = "s3cret"
	kept := *on
	kept.EdgePush.Mode, kept.EdgePush.MaxEntries = edgepush.ModeOn, edgepush.CDNs[edgepush.Cloudflare].Room+1
	kept.Cluster.Redis.URL = "redis://redis.example.com:6379"
	told := kept
	told.EdgePush.MaxEntries, told.State.BansFile = edgepush.CDNs[edgepush.Cloudflare].Room, "bans.json"
	told.Notify.AppriseURL, told.Notify.Events = "https://apprise.example.com", []string{notify.EdgePush}
	silent := told
	silent.Notify.Events = []string{"ban"}
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("secret", strings.Repeat("5e", 32))
	write("token", "cfut_abcdefghijklmnopqrstuvwxyz0123456789")
	behind := func(proof string) *config.Config {
		if proof != "" {
			proof = "proxy_proof: {cloudflare: {header: X-Proof, secret_file: secret, " + proof + "}}\n"
		}
		write("tempeh.yaml", "upstream: http://127.0.0.1:3000\ntrusted_proxies: [cloudflare]\n"+proof+
			"edge_push:\n  mode: dry_run\n  cloudflare: {account_id: 0123456789abcdef0123456789abcdef, list_id: fedcba9876543210fedcba9876543210, token_file: token}\n")
		t.Chdir(dir)
		c, err := config.Load("tempeh.yaml")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const forged = "only bans a person made are handed on: anyone with an account at cloudflare"
	person := behind("")
	person.EdgePush.Sources = []string{state.FromPerson}
	fastly := *on
	fastly.EdgePush.Cloudflare = config.EdgePushCloudflare{}
	fastly.EdgePush.Fastly, fastly.EdgePush.MaxEntries = config.EdgePushFastly{ACLID: "acl", Token: "s3cret"}, 1001
	const set = "ipset/tempeh/a1b2c3d4-5678-90ab-cdef-111111111111"
	cloudfront, balancer := *on, *behind("require: true")
	cloudfront.EdgePush.Cloudflare, balancer.EdgePush.Cloudflare = config.EdgePushCloudflare{}, config.EdgePushCloudflare{}
	cloudfront.EdgePush.AWSWAF = config.EdgePushAWSWAF{IPv4Set: "arn:aws:wafv2:us-east-1:123456789012:global/" + set, Token: "s3cret"}
	cloudfront.EdgePush.MaxEntries = 10_001
	balancer.EdgePush.AWSWAF = config.EdgePushAWSWAF{IPv4Set: "arn:aws:wafv2:eu-central-1:123456789012:regional/" + set}
	alone := *on
	alone.EdgePush.Cloudflare, alone.EdgePush.AWSWAF = config.EdgePushCloudflare{}, balancer.EdgePush.AWSWAF
	for i, c := range []struct {
		was, now *config.Config
		want     string
	}{{nil, &cloudfront, "provider=aws_waf list=tempeh/a1b2c3d4"}, {nil, &cloudfront, "AWS WAF takes 10000 entries in an IP set"}, {nil, &cloudfront, "does not name cloudfront. With no CloudFront in front"},
		{nil, &balancer, "Behind cloudflare it sees that CDN's addresses"}, {nil, &alone, "provider=aws_waf"}, {nil, off, ""}, {off, off, ""}, {nil, on, "does not name cloudflare"}, {on, on, ""}, {off, on, "mode=dry_run"}, {on, off, "is off"},
		{on, &kept, "nobody is told"}, {on, &kept, "kept in Redis alone"}, {on, &kept, "Cloudflare takes 10000 entries in all lists"}, {on, &silent, "nobody is told"},
		{nil, &fastly, "provider=fastly list=acl"}, {nil, &fastly, "Fastly takes 1000 entries in an ACL"}, {nil, &fastly, "does not name fastly"},
		{nil, behind(""), forged}, {nil, behind("require: false"), forged}, {nil, person, "mode=dry_run"}, {on, &told, "mode=on"}} {
		out.Reset()
		logEdgePush(log, c.was, c.now, c.now, c.now.Notify)
		if s := out.String(); !strings.Contains(s, c.want) || (c.want == "") != (s == "") || strings.Contains(s, "s3cret") || c.now == person && strings.Contains(s, "WARN") {
			t.Errorf("%d: %q, want %q", i, s, c.want)
		}
	}
	for _, not := range []string{"nobody is told", "Redis alone", "10000"} { // the last one: nothing is wrong
		if strings.Contains(out.String(), not) {
			t.Errorf("%s: %q", not, out.String())
		}
	}
	out.Reset()
	if logEdgePush(log, nil, &alone, &alone, notify.Options{}); strings.Contains(out.String(), "WARN") {
		t.Errorf("a load balancer with nothing in front: %s", &out)
	}
	out.Reset()
	proven := behind("require: true")
	if logEdgePush(log, nil, proven, proven, notify.Options{}); strings.Contains(out.String(), "WARN") {
		t.Errorf("nothing is wrong: %s", &out)
	}
	// A reload brings no proof: that takes a restart.
	out.Reset()
	if logEdgePush(log, off, proven, behind(""), notify.Options{}); !strings.Contains(out.String(), forged) {
		t.Errorf("%s", &out)
	}
	// Apprise may be set on the dashboard; and tempeh may have been started
	// with no place to write down what is its own.
	out.Reset()
	silent.Notify = notify.Options{}
	if logEdgePush(log, on, &silent, off, told.Notify); strings.Contains(out.String(), "nobody is told") || !strings.Contains(out.String(), "counts from the next start") {
		t.Errorf("%s", &out)
	}
}

// edge-push only asks how it stands; with sync, the list is read first.
func TestCtlEdgePush(t *testing.T) {
	var asked []string
	const dry = `{"mode":"dry_run","provider":"cloudflare","total":1,"held":{"short":1},"entries":[{"prefix":"8.8.8.8/32","ban":"ab","source":"manual"}],"held_bans":[{"value":"8.8.4.4","ban":"cd","why":"short"}]}`
	answer := dry
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	run := func(args []string) (string, error) {
		said, err := os.Create(filepath.Join(t.TempDir(), "said"))
		if err != nil {
			t.Fatal(err)
		}
		asked = nil
		out := os.Stdout
		os.Stdout = said
		err = (&ctl{base: srv.URL}).edgePush(args)
		os.Stdout = out
		said.Close()
		b, _ := os.ReadFile(said.Name())
		return string(b), err
	}
	for want, args := range map[string][]string{"GET /v1/edge-push": nil, "POST /v1/edge-push/sync": {"sync"}} {
		if s, err := run(args); err != nil || !slices.Equal(asked, []string{want}) || !strings.Contains(s, "8.8.8.8/32") || !strings.Contains(s, heldWhy["short"]) || strings.Contains(s, "ON IT") {
			t.Errorf("%q asked %q, %v:\n%s", args, asked, err, s)
		}
	}
	// Kept, each ban says whether it is there.
	for want, on := range map[string]string{" yes\n": `,"on_list":true`, " not yet\n": `,"on_list":false`, " not known\n": ""} {
		answer = strings.NewReplacer("dry_run", "on", `"manual"`, `"manual"`+on).Replace(dry)
		if s, err := run(nil); err != nil || !strings.Contains(s, "ON IT") || !strings.Contains(s, want) {
			t.Errorf("%q, %v:\n%s", want, err, s)
		}
	}
	if err := (&ctl{base: srv.URL}).edgePush([]string{"now"}); err == nil {
		t.Error("an unknown argument is taken")
	}
}

func TestEdgePushLine(t *testing.T) {
	for _, why := range edgepush.Whys {
		if heldWhy[why] == "" {
			t.Errorf("%s is not said in words", why)
		}
	}
	rep := &edgepush.Report{Mode: "dry_run", Provider: "cloudflare", Total: 3, Held: map[string]int{"short": 2, "wide": 1}}
	for want, look := range map[string]*edgepush.Check{
		"edge push: dry_run, cloudflare: 3 bans for its list, 3 held back; the list was not looked at yet": nil,
		"the list tempeh_blocks holds 2 of tempeh's, 3 to add, 1 to take off, looked at ":                  {List: "tempeh_blocks", Entries: 2, Add: 3, Remove: 1, Checked: time.Now()},
		"the list cannot be used: no such list, looked at ":                                                {Error: "no such list", Checked: time.Now()},
		"the list cannot be used: not its own (one is 9.9.9.9), looked at ":                                {Error: "not its own", Example: "9.9.9.9", Checked: time.Now()},
	} {
		if rep.Look = look; !strings.Contains(edgePushLine(rep), want) {
			t.Errorf("%q, want %q", edgePushLine(rep), want)
		}
	}
	if s := edgePushLine(&edgepush.Report{Mode: "off"}); !strings.Contains(s, "off") {
		t.Error(s)
	}
}

// What does not go as it should is said beside the line, nothing else.
func TestEdgePushNotes(t *testing.T) {
	now := time.Now()
	good := &edgepush.Check{CDN: "cloudflare", ID: "0a", List: "tempeh_blocks", Entries: 2, Remove: 1, Checked: now, Node: "a"}
	if n := edgePushNotes(&edgepush.Report{Mode: "on", Look: good, Adds: &edgepush.Writes{Last: now}, Removals: &edgepush.Writes{}}); n != nil {
		t.Errorf("all is well: %q", n)
	}
	for want, rep := range map[string]*edgepush.Report{
		"3 on the list x are still refused":                          {Look: &edgepush.Check{List: "x", Overdue: 3, Oldest: now}},
		"at least 3 on the list x are still":                         {Look: &edgepush.Check{List: "x", Overdue: 3, Oldest: now, Error: "cut"}},
		"which another worker keeps":                                 {Old: []edgepush.Check{{ID: "0a", Entries: 2}}},
		"0a may still hold 2 of tempeh's, which are taken off from":  {EmptyFrom: now.Add(time.Minute), Old: []edgepush.Check{{ID: "0a", Entries: 2}}},
		"are being taken off":                                        {EmptyFrom: now.Add(-time.Minute), Old: []edgepush.Check{{ID: "0a", Entries: 2}}},
		"0a may still hold 3 of tempeh's, which are being taken off": {Mode: "on", Old: []edgepush.Check{{ID: "0a", Entries: 3, Checked: now}}},
		"0a holds none of tempeh's any more":                         {EmptyFrom: now, Old: []edgepush.Check{{ID: "0a", Checked: now, Next: now}}},
		"room; next try soon":                                        {Adds: &edgepush.Writes{Error: "no room", Since: now}},
		"which stay there: no token":                                 {EmptyFrom: now, Old: []edgepush.Check{{ID: "0a", Entries: 2, Error: "no token"}}},
		"4 on the list old are still":                                {EmptyFrom: now, Old: []edgepush.Check{{List: "old", Entries: 9, Overdue: 4, Oldest: now}}},
		"nothing is taken off the list since":                        {Removals: &edgepush.Writes{Error: "no", Since: now, Next: now}},
		"no ban is added to the list since":                          {Adds: &edgepush.Writes{Error: "no", Since: now, Next: now}},
		"Cloudflare has not finished a change":                       {Provider: "cloudflare", Open: &edgepush.Operation{Since: now}},
		"the rule that uses the list at AWS WAF":                     {Look: &edgepush.Check{CDN: "aws_waf", List: "x", Overdue: 3, Oldest: now}},
		"the rule that uses the list at Fastly":                      {Look: &edgepush.Check{CDN: "fastly", List: "x", Overdue: 3, Oldest: now}},
		"the rule that uses the list at the CDN":                     {Look: &edgepush.Check{CDN: "\x1b[2J", List: "x", Overdue: 3, Oldest: now}},
		"a keeps the list with other settings":                       {Differs: true, Look: good},
		"at bunny, cloudflare can send":                              {Unproven: []string{"bunny", "cloudflare"}},
	} {
		if n := strings.Join(edgePushNotes(rep), "\n"); !strings.Contains(n, want) {
			t.Errorf("%q, want %q", n, want)
		}
	}

	rep := &edgepush.Report{Mode: "on", Look: good}
	if s := edgeLine(rep, false); !strings.Contains(s, "in a few minutes") {
		t.Error(s)
	}
	if s := edgeLine(rep, true); !strings.Contains(s, "during a bypass too") || !strings.Contains(s, edgeRuleOff(good)) {
		t.Error(s)
	}
	rep.Removals = &edgepush.Writes{Error: "throttled", Next: now}
	if s := edgeLine(rep, false); !strings.Contains(s, "throttled") || !strings.Contains(s, edgeRuleOff(good)) {
		t.Error(s)
	}
	old := []edgepush.Check{{List: "old", Entries: 9}}
	for want, rep := range map[string]*edgepush.Report{
		"cannot read it just now: no such list":                             {Mode: "on", Look: &edgepush.Check{List: "x", Entries: 2, Blind: true, Error: "no such list", Next: now}},
		"once Cloudflare has finished":                                      {Mode: "on", Look: good, Open: &edgepush.Operation{Since: now}},
		"the 9 on its list old before they get here; one whose":             {Mode: "on", Look: good, Old: old},
		"the 9 on its list old before they get here; one whose ban":         {Mode: "off", EmptyFrom: now.Add(-time.Minute), Old: old},
		"the 9 on its list old before they get here, and this worker":       {Mode: "off", Old: old},
		"the 9 on its list old before they get here, and this worker takes": {Mode: "dry_run", Look: good, EmptyFrom: now.Add(time.Hour), Old: old},
	} {
		if s := edgeLine(rep, false); !strings.Contains(s, want) {
			t.Errorf("%q, want %q", s, want)
		}
	}
	for _, rep := range []*edgepush.Report{nil, {Mode: "dry_run", Look: good}, {Mode: "on"}, {Mode: "on", Look: &edgepush.Check{}}} {
		if s := edgeLine(rep, true); s != "" {
			t.Errorf("nobody is refused at the CDN: %q", s)
		}
	}
}

// After a ban is lifted ctl says that the CDN may go on refusing. That it
// cannot be asked is no failure.
func TestCtlEdgeHint(t *testing.T) {
	answer, asked := "", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked++; r.Method+r.URL.Path != "GET/v1/status" || answer == "" {
			http.Error(w, "{}", http.StatusForbidden)
			return
		}
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	hint := func(c *ctl) string {
		said, err := os.Create(filepath.Join(t.TempDir(), "said"))
		if err != nil {
			t.Fatal(err)
		}
		out := os.Stdout
		os.Stdout = said
		c.edgeHint(false)
		os.Stdout = out
		said.Close()
		b, _ := os.ReadFile(said.Name())
		return string(b)
	}
	if s := hint(&ctl{base: srv.URL}); s != "" {
		t.Errorf("no answer, and said %q", s)
	}
	answer = `{"edge_push":{"mode":"on","look":{"list":"tempeh_blocks","entries":2}}}`
	if s := hint(&ctl{base: srv.URL}); !strings.Contains(s, "refuses the 2 on its list tempeh_blocks") {
		t.Errorf("%q", s)
	}
	answer, asked = "{}", 0
	if s := hint(&ctl{base: srv.URL}); s != "" || asked != 1 {
		t.Errorf("off, and said %q", s)
	}
	if s := hint(&ctl{base: srv.URL, json: true}); s != "" || asked != 1 {
		t.Errorf("--json, and said %q", s)
	}
}

// A message of edge_push's is sent, by one of the workers.
func TestTellEdgePush(t *testing.T) {
	got := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	notifier := func() *notify.Notifier {
		n := notify.New(notify.Options{AppriseURL: srv.URL, URLs: []string{"ntfy://tempeh"}, Events: []string{notify.EdgePush}, Batch: 20 * time.Millisecond},
			slog.New(slog.NewTextHandler(io.Discard, nil)))
		go n.Run(ctx)
		return n
	}
	wait := func(want string) {
		t.Helper()
		select {
		case s := <-got:
			if want == "" || !strings.Contains(s, want) {
				t.Fatalf("sent %s, want %q", s, want)
			}
		case <-time.After(map[bool]time.Duration{true: 300 * time.Millisecond, false: 10 * time.Second}[want == ""]):
			if want != "" {
				t.Fatalf("%q was not sent", want)
			}
		}
	}
	ev := func(title string) notify.Event {
		return notify.Event{Kind: notify.EdgePush, Severity: notify.Failure, Title: title}
	}
	tellEdgePush(ctx, nil, notifier())("edge_push:x", ev("alone"))
	wait("alone")

	addr := os.Getenv("TEMPEH_TEST_REDIS")
	if addr == "" {
		t.Skip("TEMPEH_TEST_REDIS is not set (redis://host:6379)")
	}
	b := make([]byte, 4)
	rand.Read(b)
	var both []func(string, notify.Event)
	for _, n := range []string{"a", "b"} {
		cl, err := cluster.New(cluster.Options{Redis: redis.Options{URL: addr}, Prefix: "test-" + hex.EncodeToString(b), Node: n, Sync: 200 * time.Millisecond, Version: "test"}, nil)
		if err != nil || !cl.Up() {
			t.Fatal("redis is down", err)
		}
		both = append(both, tellEdgePush(ctx, cl, notifier()))
	}
	both[0]("edge_push:one", ev("first"))
	wait("first")
	both[1]("edge_push:one", ev("again"))
	wait("")
	both[1]("edge_push:two", ev("another"))
	wait("another")
}
