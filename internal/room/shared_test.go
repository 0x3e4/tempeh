package room

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/redis"
)

// Two workers share one queue through Redis: the place one gave counts at
// the other, a ticket one gave is the other's next, and only one of them
// moves the queue each second.
func TestShared(t *testing.T) {
	url := os.Getenv("TEMPEH_TEST_REDIS")
	if url == "" {
		t.Skip("TEMPEH_TEST_REDIS is not set (redis://host:6379)")
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	prefix := "test-" + hex.EncodeToString(b)
	worker := func(node string) *Room {
		c, err := cluster.New(cluster.Options{Redis: redis.Options{URL: url}, Prefix: prefix, Node: node, Sync: time.Second}, nil)
		if err != nil || !c.Up() {
			t.Fatalf("redis: %v", err)
		}
		return New(NewShared(c), func(string) Options { return Options{Active: 1, Idle: time.Minute} })
	}
	a, b2 := worker("a"), worker("b")
	ctx := context.Background()
	now := time.Now()
	first := a.Visit(ctx, "shop", nil, "x", true, now)
	if !first.In || first.Pass == nil {
		t.Fatalf("the first at a: %+v", first)
	}
	b2.Tick(ctx, now) // b reads the queue: a's place is taken
	second := b2.Visit(ctx, "shop", nil, "y", true, now)
	if second.In || second.Ticket != 1 {
		t.Fatalf("the second at b: %+v", second)
	}
	if again := a.Visit(ctx, "shop", nil, "y", true, now); again.Ticket != 1 {
		t.Errorf("the same address at a: %+v", again)
	}
	third := a.Visit(ctx, "shop", nil, "z", true, now)
	if third.Ticket != 2 {
		t.Errorf("the third at a: %+v", third)
	}
	// A minute later the first left: one tick lets ticket 1 in, wherever it
	// runs, and only once.
	later := now.Add(time.Minute + 2*time.Second)
	mid := now.Add(30 * time.Second) // the waiting pages ask meanwhile
	b2.Visit(ctx, "shop", second.Pass, "y", true, mid)
	a.Visit(ctx, "shop", third.Pass, "z", true, mid)
	a.Tick(ctx, later)
	b2.Tick(ctx, later)
	if v := b2.Visit(ctx, "shop", second.Pass, "y", true, later); !v.In {
		t.Errorf("ticket 1 at b: %+v", v)
	}
	if v := a.Visit(ctx, "shop", third.Pass, "z", true, later); v.In || v.Ahead != 0 {
		t.Errorf("ticket 2 waits, next: %+v", v)
	}
}

// The order of an event's pre-queue is the one the first worker drew: the
// other takes it, though it drew its own.
func TestSharedOrder(t *testing.T) {
	url := os.Getenv("TEMPEH_TEST_REDIS")
	if url == "" {
		t.Skip("TEMPEH_TEST_REDIS is not set (redis://host:6379)")
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	prefix := "test-" + hex.EncodeToString(b)
	start := time.Now().Add(time.Minute).Truncate(time.Second)
	ev := Event{Name: "sale", Start: start, End: start.Add(time.Hour), Prequeue: time.Hour, Shuffle: true}
	worker := func(node string) *Room {
		c, err := cluster.New(cluster.Options{Redis: redis.Options{URL: url}, Prefix: prefix, Node: node, Sync: time.Second}, nil)
		if err != nil || !c.Up() {
			t.Fatalf("redis: %v", err)
		}
		return New(NewShared(c), func(string) Options { return Options{Active: 1, Idle: time.Minute, Events: []Event{ev}} })
	}
	a, b2 := worker("a"), worker("b")
	ctx := context.Background()
	now := time.Now()
	for i := range 20 {
		a.Visit(ctx, "shop", nil, "x"+strconv.Itoa(i), true, now)
	}
	a.Tick(ctx, start)
	b2.Visit(ctx, "shop", nil, "y", true, start)
	b2.Tick(ctx, start)
	oa, ob := a.queues["shop"].orders, b2.queues["shop"].orders
	if len(oa) != 1 || oa.String() != ob.String() {
		t.Fatalf("orders %+v %+v", oa, ob)
	}
	if oa[0].start != start.Unix() || oa[0].tickets < 20 {
		t.Errorf("order %+v", oa)
	}
	// A third worker, new, reads them from Redis.
	c := worker("c")
	c.Visit(ctx, "shop", nil, "z", true, start)
	c.Tick(ctx, start.Add(time.Second))
	if oc := c.queues["shop"].orders; oc.String() != oa.String() {
		t.Errorf("a new worker's orders %+v", oc)
	}
}
