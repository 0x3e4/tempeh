package cluster_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/redis"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/swarm"
)

// workers connects n workers (a, b, ...) to the Redis server named by
// TEMPEH_TEST_REDIS, under a prefix of their own.
func workers(t *testing.T, n int) ([]*cluster.Cluster, string) {
	if os.Getenv("TEMPEH_TEST_REDIS") == "" {
		t.Skip("TEMPEH_TEST_REDIS is not set (redis://host:6379)")
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	prefix := "test-" + hex.EncodeToString(b)
	var out []*cluster.Cluster
	for i := range n {
		out = append(out, connect(t, prefix, string(rune('a'+i))))
	}
	return out, prefix
}

func connect(t *testing.T, prefix, node string) *cluster.Cluster {
	t.Helper()
	url := os.Getenv("TEMPEH_TEST_REDIS")
	c, err := cluster.New(cluster.Options{Redis: redis.Options{URL: url}, Prefix: prefix,
		Node: node, Sync: 200 * time.Millisecond, Events: 1000, Version: "1.2.3-" + node}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Up() {
		t.Fatalf("redis at %s is down", url)
	}
	return c
}

func TestCounters(t *testing.T) {
	ws, prefix := workers(t, 2)
	ctx := context.Background()
	trackers := []*state.Tracker{state.NewTracker(1000, time.Minute), state.NewTracker(1000, time.Minute)}
	swarms := []*swarm.Tracker{swarm.NewTracker(1000, time.Minute), swarm.NewTracker(1000, time.Minute)}
	for i, c := range ws {
		trackers[i].Share()
		c.Share("clients", trackers[i], false)
		swarms[i].Share()
		c.Share("swarms", swarms[i], true)
	}
	ip := netip.MustParseAddr("192.0.2.9")
	for range 20 {
		trackers[0].ObserveRequest(ip, "/", 1)
		swarms[0].Observe("example.com", "aaaaaaaaaaaa", swarm.Sample{Client: ip, URI: "/", Family: "curl"})
	}
	trackers[0].ObserveResponse(ip, 403, 25, 0, 0)
	ws[0].Round(ctx)
	ws[1].Round(ctx)

	// b: the swarm only a saw is listed, and the client's next request
	// counts on top of a's.
	if top := swarms[1].Top("", 5); len(top) != 1 || top[0].Rate1m != 20 || top[0].Family != "curl" {
		t.Errorf("swarms on b: %+v", top)
	}
	st := trackers[1].ObserveRequest(ip, "/", 1)
	if st.Rate1m != 1 {
		t.Errorf("before b's exchange: %+v", st) // b imports keys it changed
	}
	ws[1].Round(ctx)
	if st, _ := trackers[1].Lookup(ip); st.Rate1m != 21 || st.Penalty != 25 {
		t.Errorf("after b's exchange: %+v", st)
	}

	// Forgiven on b: gone on a after both exchanged.
	trackers[1].Forgive(ip)
	ws[1].Round(ctx)
	trackers[0].ObserveRequest(ip, "/", 1)
	ws[0].Round(ctx)
	if st, _ := trackers[0].Lookup(ip); st.Penalty != 0 || st.Rate1m != 22 {
		t.Errorf("a after b forgave: %+v", st)
	}

	// a restarts: the new process finds what the old one counted.
	again := connect(t, prefix, "a")
	fresh := state.NewTracker(1000, time.Minute)
	fresh.Share()
	again.Share("clients", fresh, false)
	fresh.Fetch = func(key string) { _ = again.Fetch(ctx, "clients", key) }
	if st, ok := fresh.Lookup(ip); !ok || st.Rate1m != 22 {
		t.Errorf("after a restart: %+v %v", st, ok)
	}
}

func TestBansAndModes(t *testing.T) {
	ws, _ := workers(t, 2)
	// a has a ban in its file from before the cluster used Redis.
	file := filepath.Join(t.TempDir(), "bans.json")
	a, err := state.NewBans(file)
	if err != nil {
		t.Fatal(err)
	}
	old, err := a.Add("ip", "203.0.113.1", "from before", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Share(ws[0].Set("bans")); err != nil {
		t.Fatal(err)
	}
	b, _ := state.NewBans("")
	if err := b.Share(ws[1].Set("bans")); err != nil {
		t.Fatal(err)
	}
	who := func(ip string) state.Identity { return state.Identity{Addr: netip.MustParseAddr(ip)} }
	if b.Find(who("203.0.113.1")) == nil {
		t.Error("the file's ban did not reach b")
	}
	ban, err := b.Add("cidr", "198.51.100.0/24", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Refresh(); err != nil || a.Find(who("198.51.100.7")) == nil {
		t.Errorf("b's ban on a: %v", err)
	}
	for range 3 {
		a.Match(who("198.51.100.7"))
	}
	if err := a.FlushHits(); err != nil {
		t.Fatal(err)
	}
	for _, x := range b.List() {
		if x.ID == ban.ID && x.Hits != 3 {
			t.Errorf("hits on b: %d, want 3", x.Hits)
		}
	}
	if ok, err := a.Remove(old.ID); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if err := b.Refresh(); err != nil || b.Find(who("203.0.113.1")) != nil {
		t.Errorf("removed on a, still on b: %v", err)
	}

	ma, _ := state.NewRuleModes("")
	mb, _ := state.NewRuleModes("")
	if err := ma.Share(ws[0].Set("rule_modes")); err != nil {
		t.Fatal(err)
	}
	if err := mb.Share(ws[1].Set("rule_modes")); err != nil {
		t.Fatal(err)
	}
	if err := ma.Set("some-rule", engine.ModeEnforce); err != nil {
		t.Fatal(err)
	}
	if changed, err := mb.Refresh(); !changed || err != nil || mb.All()["some-rule"] != engine.ModeEnforce {
		t.Errorf("mode on b: %v %v %v", changed, err, mb.All())
	}
	if changed, _ := mb.Refresh(); changed {
		t.Error("changed again without a change")
	}
}

func TestBlocklist(t *testing.T) {
	ws, _ := workers(t, 2)
	a, b := state.NewBlocklist(100), state.NewBlocklist(100)
	a.Share(ws[0].Set("blocklist"))
	b.Share(ws[1].Set("blocklist"))
	p := netip.MustParsePrefix("192.0.2.66/32")
	a.Add(p, time.Hour, "penalty 300")
	for _, l := range []*state.Blocklist{a, b} {
		if err := l.Exchange(); err != nil {
			t.Fatal(err)
		}
	}
	if _, es, _ := b.Snapshot(); len(es) != 1 || es[0].Prefix != p || es[0].Reason != "penalty 300" {
		t.Fatalf("on b: %+v", es)
	}
	b.Remove(p)
	if err := b.Exchange(); err != nil {
		t.Fatal(err)
	}
	if err := a.Exchange(); err != nil {
		t.Fatal(err)
	}
	if _, es, _ := a.Snapshot(); len(es) != 0 {
		t.Errorf("removed on b, still on a: %+v", es)
	}
}

// After Redis lost its data the workers keep every escalation, whatever
// the first write after the loss is, and DeleteIf removes a field only
// while it holds what was read.
func TestBlocklistAfterLoss(t *testing.T) {
	ws, prefix := workers(t, 2)
	a, b := state.NewBlocklist(100), state.NewBlocklist(100)
	a.Share(ws[0].Set("blocklist"))
	b.Share(ws[1].Set("blocklist"))
	a.Add(netip.MustParsePrefix("192.0.2.1/32"), time.Hour, "r")
	b.Add(netip.MustParsePrefix("198.51.100.7/32"), time.Hour, "r")
	for range 2 {
		for _, l := range []*state.Blocklist{a, b} {
			if err := l.Exchange(); err != nil {
				t.Fatal(err)
			}
		}
	}

	wipe(t, prefix)
	a.Add(netip.MustParsePrefix("203.0.113.9/32"), time.Hour, "r")
	for range 2 {
		for _, l := range []*state.Blocklist{a, b} {
			if err := l.Exchange(); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, l := range []*state.Blocklist{a, b} {
		if _, es, _ := l.Snapshot(); len(es) != 3 {
			t.Errorf("worker %d holds %d entries after the loss, want 3: %+v", i, len(es), es)
		}
	}

	set := ws[0].Set("deleteif")
	if err := set.Put("f", "new"); err != nil {
		t.Fatal(err)
	}
	before, _ := set.Version()
	if err := set.DeleteIf("f", "old"); err != nil {
		t.Fatal(err)
	}
	if m, v, _ := set.Load(); m["f"] != "new" || v != before {
		t.Errorf("DeleteIf of another value: %v at %d (was %d)", m, v, before)
	}
	if err := set.Put("g", "1", "h", "2"); err != nil {
		t.Fatal(err)
	}
	before, _ = set.Version()
	if err := set.DeleteIf("f", "new", "g", "1", "h", "changed"); err != nil {
		t.Fatal(err)
	}
	if m, v, _ := set.Load(); len(m) != 1 || m["h"] != "2" || v != before+1 {
		t.Errorf("DeleteIf of two values: %v at %d (was %d), want h left and one change", m, v, before)
	}
}

func TestEvents(t *testing.T) {
	ws, prefix := workers(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ws[0].Run(ctx)
	dir := t.TempDir()
	var logs []*events.Log
	for i, c := range ws {
		if err := os.MkdirAll(filepath.Join(dir, c.Node()), 0o750); err != nil {
			t.Fatal(err)
		}
		l, err := events.Open(events.Options{Path: filepath.Join(dir, c.Node(), "events.jsonl"), Node: c.Node(), SampleAllowed: 1})
		if err != nil {
			t.Fatal(err)
		}
		l.ShareVia(ws[i])
		logs = append(logs, l)
	}
	defer func() {
		for _, l := range logs {
			if l != nil {
				l.Close()
			}
		}
	}()
	since := time.Now().Add(-time.Minute)
	logs[0].Record(events.Event{Request: engine.Request{ID: "r1", Time: time.Now(), Path: "/one"}})
	logs[0].Record(events.Event{Request: engine.Request{ID: "r2", Time: time.Now(), Path: "/two"}})

	// b gets them from the stream once a's writer sent them.
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, err := logs[1].Restore(since, nil)
		if err != nil {
			t.Fatal(err)
		}
		if n == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if ev, ok := logs[1].Get("r2"); !ok || ev.Node != "a" || ev.Request.Path != "/two" {
		t.Fatalf("r2 on b: %+v %v", ev, ok)
	}
	// What a records later, b follows.
	logs[0].Record(events.Event{Request: engine.Request{ID: "r3", Time: time.Now(), Path: "/three"}})
	follow, stop := context.WithCancel(ctx)
	go logs[1].Follow(follow, 100*time.Millisecond, nil)
	for time.Now().Before(deadline.Add(5 * time.Second)) {
		if _, ok := logs[1].Get("r3"); ok {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	stop()
	if _, ok := logs[1].Get("r3"); !ok {
		t.Error("b did not follow r3")
	}
	// a doesn't read its own back from the stream: they are in its file.
	if n, _ := logs[0].Scan(ctx, since, func(*events.Event) bool { return true }); n != 3 {
		t.Errorf("a scans %d events, want 3", n)
	}
	nodes := logs[1].Nodes()
	if len(nodes) != 2 || nodes[1].Name != "a" || nodes[1].Up == nil || !*nodes[1].Up {
		t.Errorf("nodes on b: %+v", nodes)
	}
	// Its heartbeat names the version a runs and since when; a says when it
	// last synced.
	if len(nodes) == 2 && (nodes[1].Version != "1.2.3-a" || nodes[1].Started.IsZero()) {
		t.Errorf("a's heartbeat on b: version %q, started %v", nodes[1].Version, nodes[1].Started)
	}
	if s := ws[0].Synced(); s.IsZero() || time.Since(s) > 5*time.Second || ws[0].Every() != 200*time.Millisecond {
		t.Errorf("a synced %v, every %v", s, ws[0].Every())
	}
	if !ws[1].Synced().IsZero() {
		t.Errorf("b never ran, yet synced %v", ws[1].Synced())
	}

	// a is replaced on an empty disk: the new process finds the old one's
	// decisions in the stream.
	fresh := filepath.Join(t.TempDir(), "events.jsonl")
	l, err := events.Open(events.Options{Path: fresh, Node: "a", SampleAllowed: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.ShareVia(connect(t, prefix, "a"))
	if n, err := l.Restore(since, nil); n != 3 || err != nil {
		t.Errorf("the new a restored %d events, want 3 (%v)", n, err)
	}
	// With its disk kept, a restarting worker reads its own from the file
	// only.
	logs[0].Close()
	logs[0] = nil
	l2, err := events.Open(events.Options{Path: filepath.Join(dir, "a", "events.jsonl"), Node: "a", SampleAllowed: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	l2.ShareVia(connect(t, prefix, "a"))
	if n, _ := l2.Restore(since, nil); n != 3 {
		t.Errorf("a restarted on its disk restored %d events, want 3", n)
	}
}

// A value kept for a while, and a counter the workers share: what GreyNoise's
// answers and its daily count use.
func TestPutForAndIncr(t *testing.T) {
	ws, _ := workers(t, 2)
	ctx := context.Background()
	if err := ws[0].PutFor(ctx, "gn:test", "kept", 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if v, err := ws[1].Get(ctx, "gn:test"); err != nil || v != "kept" {
		t.Fatalf("the other worker reads %q %v", v, err)
	}
	time.Sleep(400 * time.Millisecond)
	if v, _ := ws[1].Get(ctx, "gn:test"); v != "" {
		t.Errorf("still there after its time: %q", v)
	}
	for i, w := range []*cluster.Cluster{ws[0], ws[1], ws[0]} {
		if n, err := w.Incr(ctx, "gn:day", 200*time.Millisecond); err != nil || n != int64(i+1) {
			t.Fatalf("count %d: %d %v", i+1, n, err)
		}
	}
	time.Sleep(400 * time.Millisecond)
	if n, _ := ws[1].Incr(ctx, "gn:day", time.Second); n != 1 {
		t.Errorf("after its time the count starts over: %d", n)
	}
}

// Counters moved by n, and scored sets: who was seen when, as the waiting
// room keeps its queue.
func TestAddAndMarks(t *testing.T) {
	ws, _ := workers(t, 2)
	ctx := context.Background()
	if n, err := ws[0].Add(ctx, "room:served", 3, time.Minute); err != nil || n != 3 {
		t.Fatalf("add: %d %v", n, err)
	}
	if n, _ := ws[1].Add(ctx, "room:served", 2, time.Minute); n != 5 {
		t.Errorf("the other worker's: %d", n)
	}
	if err := ws[0].Mark(ctx, "room:active", time.Minute, 100, "a", 200, "b", 300, "c"); err != nil {
		t.Fatal(err)
	}
	if n, err := ws[1].Marked(ctx, "room:active", 200); err != nil || n != 2 {
		t.Errorf("marked since 200: %d %v", n, err)
	}
	if s, ok, err := ws[1].Score(ctx, "room:active", "b"); err != nil || !ok || s != 200 {
		t.Errorf("score b: %v %v %v", s, ok, err)
	}
	if _, ok, err := ws[1].Score(ctx, "room:active", "nobody"); err != nil || ok {
		t.Errorf("score of none: %v %v", ok, err)
	}
	if err := ws[0].Unmark(ctx, "room:active", 200); err != nil {
		t.Fatal(err)
	}
	if n, _ := ws[1].Marked(ctx, "room:active", 0); n != 2 {
		t.Errorf("after unmark below 200: %d", n)
	}
}

func TestPushAndList(t *testing.T) {
	ws, _ := workers(t, 2)
	ctx := context.Background()
	for i, v := range []string{"1", "2", "3", "4"} {
		if err := ws[i%2].Push(ctx, "latest", v, 3, 300*time.Millisecond); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ws[1].List(ctx, "latest", 10)
	if err != nil || len(got) != 3 || got[0] != "4" || got[2] != "2" {
		t.Fatalf("the latest three of both, newest first: %q %v", got, err)
	}
	if got, _ := ws[0].List(ctx, "latest", 1); len(got) != 1 || got[0] != "4" {
		t.Errorf("one: %q", got)
	}
	time.Sleep(500 * time.Millisecond)
	if got, err := ws[0].List(ctx, "latest", 10); err != nil || len(got) != 0 {
		t.Errorf("gone after its time: %q %v", got, err)
	}
}

func TestSecretAndLock(t *testing.T) {
	ws, _ := workers(t, 2)
	ctx := context.Background()
	s1, err := ws[0].Secret("k", func() (string, error) { return "from-a", nil })
	if err != nil || s1 != "from-a" {
		t.Fatalf("a: %q %v", s1, err)
	}
	s2, _ := ws[1].Secret("k", func() (string, error) { return "from-b", nil })
	if s2 != "from-a" {
		t.Errorf("b got %q, want a's", s2)
	}
	unlock, err := ws[0].Lock(ctx, "job", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws[1].Lock(ctx, "job", time.Minute); !errors.Is(err, cluster.ErrLocked) {
		t.Errorf("b took a's lock: %v", err)
	}
	unlock()
	if unlock, err := ws[1].Lock(ctx, "job", time.Minute); err != nil {
		t.Errorf("after unlock: %v", err)
	} else {
		unlock()
	}
}

// One worker leads at a time; it renews its lead, and nobody else gives it up.
func TestLead(t *testing.T) {
	ws, prefix := workers(t, 2)
	ctx := context.Background()
	lead := func(w int, ttl time.Duration, want bool) {
		t.Helper()
		if got, err := ws[w].Lead(ctx, "x:lead", ttl); err != nil || got != want {
			t.Fatalf("%d leads: %v, %v; want %v", w, got, err, want)
		}
	}
	lead(0, 300*time.Millisecond, true)
	lead(1, time.Minute, false)
	lead(0, time.Minute, true) // renewed: past the first ttl
	time.Sleep(400 * time.Millisecond)
	lead(1, time.Minute, false)
	if err := ws[1].Unlead(ctx, "x:lead"); err != nil {
		t.Fatal(err)
	}
	lead(1, time.Minute, false)
	if err := ws[0].Unlead(ctx, "x:lead"); err != nil {
		t.Fatal(err)
	}
	lead(1, 200*time.Millisecond, true)
	time.Sleep(400 * time.Millisecond) // gone without a word
	lead(0, time.Minute, true)
	// The same worker started again is another one: what it began before may
	// still be under way.
	again := connect(t, prefix, "a")
	if got, err := again.Lead(ctx, "x:lead", time.Minute); err != nil || got {
		t.Fatalf("a worker started again leads at once: %v, %v", got, err)
	}
}

// wipe deletes every key under prefix, as a Redis restarting without its
// data would.
func wipe(t *testing.T, prefix string) {
	t.Helper()
	c, err := redis.New(redis.Options{URL: os.Getenv("TEMPEH_TEST_REDIS")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	cursor := "0"
	for {
		v, err := c.Do(ctx, "SCAN", cursor, "MATCH", prefix+":*", "COUNT", 1000)
		if err != nil {
			t.Fatal(err)
		}
		parts := v.Array()
		cursor = parts[0].String()
		for _, k := range parts[1].Array() {
			if _, err := c.Do(ctx, "DEL", k.String()); err != nil {
				t.Fatal(err)
			}
		}
		if cursor == "0" {
			return
		}
	}
}

func TestRedisLosesData(t *testing.T) {
	ws, prefix := workers(t, 2)
	ctx := context.Background()
	a, _ := state.NewBans("")
	b, _ := state.NewBans("")
	ma, _ := state.NewRuleModes("")
	for i, x := range []*state.Bans{a, b} {
		if err := x.Share(ws[i].Set("bans")); err != nil {
			t.Fatal(err)
		}
	}
	if err := ma.Share(ws[0].Set("rule_modes")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Add("ip", "192.0.2.1", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := ma.Set("r1", engine.ModeOff); err != nil {
		t.Fatal(err)
	}
	if _, err := ws[0].Secret("challenge-key", func() (string, error) { return "k1", nil }); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(); err != nil {
		t.Fatal(err)
	}

	wipe(t, prefix)

	// The workers notice the empty store, give it what they have, and
	// keep their bans and modes.
	for range 2 {
		for _, x := range []*state.Bans{a, b} {
			if err := x.Refresh(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ma.Refresh(); err != nil {
			t.Fatal(err)
		}
	}
	who := state.Identity{Addr: netip.MustParseAddr("192.0.2.1")}
	if a.Find(who) == nil || b.Find(who) == nil {
		t.Error("the ban is gone after Redis lost its data")
	}
	if ma.All()["r1"] != engine.ModeOff {
		t.Errorf("modes after the loss: %v", ma.All())
	}
	c, _ := state.NewBans("")
	if err := c.Share(ws[1].Set("bans")); err != nil || c.Find(who) == nil {
		t.Errorf("a worker starting after the loss lacks the ban: %v", err)
	}
	// The heartbeat puts the secret back before another worker makes up
	// its own.
	ws[0].Round(ctx)
	if s, _ := ws[1].Secret("challenge-key", func() (string, error) { return "k2", nil }); s != "k1" {
		t.Errorf("secret after the loss: %q, want k1", s)
	}
}

// Regression: after Redis lost its data, a set's version starts again at a
// random number, not at 0: counting up from 0, it could reach the version
// a worker read last exactly, and that worker would miss the change.
func TestVersionAfterLoss(t *testing.T) {
	ws, prefix := workers(t, 2)
	a, _ := state.NewBans("")
	b, _ := state.NewBans("")
	a.Share(ws[0].Set("bans"))
	b.Share(ws[1].Set("bans"))
	if _, err := a.Add("ip", "192.0.2.1", "", 0); err != nil {
		t.Fatal(err)
	}
	b.Refresh()
	before, _ := ws[0].Set("bans").Version()

	wipe(t, prefix)
	if v, _ := ws[0].Set("bans").Version(); v != 0 {
		t.Fatalf("a wiped set has version %d", v)
	}
	if _, err := a.Add("ip", "192.0.2.2", "", 0); err != nil {
		t.Fatal(err)
	}
	after, _ := ws[0].Set("bans").Version()
	if after == before || after < 1<<40 {
		t.Fatalf("version %d before the loss, %d after: counted up from 0", before, after)
	}
	b.Refresh()
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		if b.Find(state.Identity{Addr: netip.MustParseAddr(ip)}) == nil {
			f, v, _ := ws[1].Set("bans").Load()
			t.Errorf("the other worker lacks %s after the loss: b has %d, store %d at %d, a has %d", ip, len(b.List()), len(f), v, len(a.List()))
		}
	}
}

// A worker that made up its own secret (Redis was away when it started)
// takes the cluster's once Redis answers, and tells whoever watches.
func TestSecretAdopted(t *testing.T) {
	ws, prefix := workers(t, 1)
	ctx := context.Background()
	if s, _ := ws[0].Secret("k", func() (string, error) { return "mine", nil }); s != "mine" {
		t.Fatalf("secret %q", s)
	}
	got := make(chan string, 1)
	ws[0].Watch("k", func(v string) { got <- v })
	raw, err := redis.New(redis.Options{URL: os.Getenv("TEMPEH_TEST_REDIS")})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Do(ctx, "SET", prefix+":secret:k", "theirs"); err != nil {
		t.Fatal(err)
	}
	ws[0].Round(ctx)
	select {
	case v := <-got:
		if v != "theirs" {
			t.Errorf("adopted %q", v)
		}
	default:
		t.Error("the cluster's secret was not taken")
	}
}

func TestClaim(t *testing.T) {
	ws, _ := workers(t, 2)
	ctx := context.Background()
	until := time.Now().Add(time.Minute)
	if ok, err := ws[0].Claim(ctx, "nonce:x", until); !ok || err != nil {
		t.Fatalf("first claim: %v %v", ok, err)
	}
	if ok, err := ws[1].Claim(ctx, "nonce:x", until); ok || err != nil {
		t.Errorf("second claim on another worker: %v %v", ok, err)
	}
}
