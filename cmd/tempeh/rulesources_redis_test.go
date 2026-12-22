package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/redis"
	"github.com/0x3e4/tempeh/internal/rulesource"
)

// Two hosts that share nothing but Redis: one looks at the source, both
// have its rules, and a decision made on one holds on the other. A Redis
// that lost its data gets them back from the hosts.
func TestRuleSourceSyncOverRedis(t *testing.T) {
	addr := os.Getenv("TEMPEH_TEST_REDIS")
	if addr == "" {
		t.Skip("TEMPEH_TEST_REDIS is not set (redis://host:6379)")
	}
	b := make([]byte, 4)
	rand.Read(b)
	prefix := "test-" + hex.EncodeToString(b)
	p := newPublisher(t)
	p.publish(pathRule("a", "/1"))
	type host struct {
		*sourceWorker
		mirror *sigmaMirror
	}
	var hosts []host
	for _, n := range []string{"a", "b"} {
		cl, err := cluster.New(cluster.Options{Redis: redis.Options{URL: addr}, Prefix: prefix, Node: n, Sync: 200 * time.Millisecond, Version: "test"}, nil)
		if err != nil || !cl.Up() {
			t.Fatal("redis is down", err)
		}
		w := newSourceWorker(t, t.TempDir(), p, "review")
		w.syncer.cl = cl
		hosts = append(hosts, host{w, &sigmaMirror{set: cl.Set(sourceSetName), ext: rulesource.StateFile("", "")}})
	}
	a, c := hosts[0], hosts[1]
	mirror := func(h host) {
		t.Helper()
		if _, err := h.mirror.sync(h.cfg.RuleSourcesDir()); err != nil {
			t.Fatal(err)
		}
		h.syncer.reload()
	}
	ctx := context.Background()
	mirror(a) // as at the start, with nothing there yet
	mirror(c)
	if d, err := a.syncer.sync(ctx, a.source(), false); err != nil || d == nil || len(d.New) != 1 {
		t.Fatalf("first: %+v, %v", d, err)
	}
	if d, err := c.syncer.sync(ctx, c.source(), false); err != nil || p.gets.Load() != 1 {
		t.Errorf("the other host looked too: %+v, %v", d, err)
	}
	mirror(c)
	if c.mode("team.a") != engine.ModeShadow {
		t.Fatalf("mirrored: %q", c.mode("team.a"))
	}

	for _, h := range hosts {
		h.modes.Set("team.a", engine.ModeEnforce)
		h.syncer.reload()
	}
	p.publish(pathRule("a", "/2"))
	if _, err := c.syncer.Sync(ctx, c.source()); err != nil {
		t.Fatal(err)
	}
	mirror(a)
	st, _ := rulesource.ReadState(a.cfg.RuleSourcesDir(), "team")
	if st == nil || len(st.Changes) != 1 || a.mode("team.a@next") != engine.ModeShadow {
		t.Fatalf("a change on the other host: %+v", st)
	}
	if err := a.syncer.Decide(a.source(), "team.a", st.Changes[0].Hash, true); err != nil {
		t.Fatal(err)
	}
	mirror(c)
	if c.mode("team.a@next") != "" || c.mode("team.a") != engine.ModeEnforce {
		t.Error("the decision did not reach the other host")
	}

	// Redis started empty: the hosts' copies count.
	rc, err := redis.New(redis.Options{URL: addr})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if _, err := rc.Do(ctx, "EVAL", "for _, k in ipairs(redis.call('KEYS', ARGV[1])) do redis.call('DEL', k) end", 0, prefix+"*"); err != nil {
		t.Fatal(err)
	}
	if d, err := a.syncer.Sync(ctx, a.source()); err != nil || d != nil && len(d.New) != 0 {
		t.Errorf("after Redis lost its data: %+v, %v", d, err)
	}
	if a.mode("team.a") != engine.ModeEnforce {
		t.Error("the rule is not enforced any more")
	}
	mirror(a)
	mirror(c)
	if c.mode("team.a") != engine.ModeEnforce {
		t.Error("nor on the other host")
	}
}
