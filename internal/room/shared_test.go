package room

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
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
	a.Tick(ctx, later)
	b2.Tick(ctx, later)
	if v := b2.Visit(ctx, "shop", second.Pass, "y", true, later); !v.In {
		t.Errorf("ticket 1 at b: %+v", v)
	}
	if v := a.Visit(ctx, "shop", third.Pass, "z", true, later); v.In || v.Ahead != 0 {
		t.Errorf("ticket 2 waits, next: %+v", v)
	}
}
