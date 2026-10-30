package swarm

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

func addr(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(10 + i>>16), byte(i >> 8), byte(i), 1})
}

func TestHLL(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, n := range []int{0, 1, 10, 100, 1000, 20_000, 400_000} {
		var h hll
		for range n {
			h.add(r.Uint64())
		}
		got := h.estimate()
		if n == 0 {
			if got != 0 {
				t.Errorf("empty: %v", got)
			}
			continue
		}
		if e := math.Abs(got-float64(n)) / float64(n); e > 0.25 {
			t.Errorf("%d distinct estimated as %.0f (%.0f%% off)", n, got, e*100)
		}
	}
}

// A residential swarm and a crowd from the same browser: the shares tell
// them apart, the size doesn't.
func TestSwarmAndCrowd(t *testing.T) {
	tr := NewTracker(1000, 10*time.Minute)
	now := time.Unix(1_800_000_000, 0) // on a minute
	tr.now = func() time.Time { return now }

	var bot Stats
	for i := range 2000 {
		bot = tr.Observe("shop.example.com", "bots", Sample{Client: addr(i), URI: fmt.Sprintf("/product/%d?color=%d", i, i%7)})
	}
	if bot.Rate1m != 2000 || bot.IPs1m < 1200 || bot.IPs1m > 2800 {
		t.Fatalf("swarm size: %+v", bot)
	}
	if bot.Spread() < 0.6 || bot.Cookieless != 1 || bot.Refererless != 1 || bot.PerIP() > 1.3 {
		t.Fatalf("swarm shares: %+v spread %.2f", bot, bot.Spread())
	}

	// 2000 people from a link to the same article; a third come back with
	// a cookie, most arrive with a referer.
	var crowd Stats
	for i := range 2000 {
		crowd = tr.Observe("shop.example.com", "people", Sample{Client: addr(i), URI: "/blog/launch",
			Cookie: i%3 == 0, Referer: i%10 != 0})
	}
	if crowd.Spread() > 0.01 || crowd.Refererless > 0.11 || crowd.IPs1m < 1200 {
		t.Fatalf("crowd: %+v spread %.2f", crowd, crowd.Spread())
	}

	// Another host is another swarm.
	if st := tr.Observe("blog.example.com", "bots", Sample{Client: addr(1), URI: "/"}); st.Rate1m != 1 {
		t.Fatalf("hosts share counters: %+v", st)
	}

	top := tr.Top("shop.example.com", 10)
	if len(top) != 2 || top[0].Host != "shop.example.com" {
		t.Fatalf("top: %+v", top)
	}
}

// The previous minute counts by how much of it is still in the window, and
// distinct clients it shares with the current minute count once.
func TestWindow(t *testing.T) {
	tr := NewTracker(1000, 10*time.Minute)
	now := time.Unix(1_800_000_000, 0)
	tr.now = func() time.Time { return now }
	for i := range 100 {
		tr.Observe("h", "s", Sample{Client: addr(i), URI: "/"})
	}
	now = now.Add(90 * time.Second) // half the previous minute is still in
	st := tr.Observe("h", "s", Sample{Client: addr(0), URI: "/"})
	if st.Rate1m != 51 {
		t.Fatalf("rate %d, want 51", st.Rate1m)
	}
	if st.IPs1m < 40 || st.IPs1m > 62 {
		t.Fatalf("ips %d, want about 50", st.IPs1m)
	}
	now = now.Add(2 * time.Minute)
	if st := tr.Observe("h", "s", Sample{Client: addr(0), URI: "/"}); st.Rate1m != 1 || st.IPs1m != 1 {
		t.Fatalf("after two idle minutes: %+v", st)
	}
	if got := tr.Top("", 10); len(got) != 1 {
		t.Fatalf("top: %+v", got)
	}
}

// Made-up fingerprints evict each other, not the big swarm.
func TestEviction(t *testing.T) {
	tr := NewTracker(160, 10*time.Minute) // 10 per shard
	for i := range 500 {
		tr.Observe("h", "big", Sample{Client: addr(i), URI: "/"})
	}
	for i := range 10_000 {
		tr.Observe("h", fmt.Sprintf("fake%d", i), Sample{Client: addr(i), URI: "/"})
	}
	if n := tr.Len(); n > 160 {
		t.Fatalf("%d tracked, limit 160", n)
	}
	found := false
	for _, s := range tr.Top("h", 200) {
		if s.ID == "big" {
			found = s.Rate1m == 500
		}
	}
	if !found {
		t.Fatal("the big swarm was evicted")
	}
}

func TestID(t *testing.T) {
	req := func(lang string) *engine.Request {
		return &engine.Request{Headers: map[string]string{"accept-language": lang, "accept": "text/html", "cookie": "a=1"},
			TLS: engine.TLSInfo{JA4: "t13d1516h2_8daaf6152771_02713d6af862"}, Client: engine.ClientInfo{UAFamily: "Chrome", HeaderHash: "abc"}}
	}
	a, b := req("en-US"), req("en-US")
	b.Headers["cookie"] = "other"
	b.Headers["referer"] = "https://example.com/"
	if ID(a) != ID(b) {
		t.Error("cookie or referer changed the swarm")
	}
	if ID(a) == ID(req("de-DE")) {
		t.Error("accept-language did not")
	}
	if len(ID(a)) != 12 {
		t.Error(ID(a))
	}
}

// A swarm remembers what its clients earned: the share it got refused in
// the last minute, and a penalty that decays and keeps it in the table
// while it is idle.
func TestReputation(t *testing.T) {
	tr := NewTracker(160, 10*time.Minute) // 10 per shard
	now := time.Unix(1_800_000_000, 0)
	tr.now = func() time.Time { return now }
	for i := range 10 {
		tr.Observe("h", "bad", Sample{Client: addr(i), URI: "/"})
		tr.Judge("h", "bad", i < 8, 25)
	}
	tr.Judge("h", "unknown", true, 25) // never observed: nothing to attach to
	st := tr.Observe("h", "bad", Sample{Client: addr(99), URI: "/"})
	if st.Blocked < 0.7 || st.Blocked > 0.75 || st.Penalty != 250 {
		t.Fatalf("after 8 of 10 refused: %+v", st)
	}

	now = now.Add(10 * time.Minute) // one half-life, idle
	for i := range 2000 {           // made-up fingerprints try to push it out
		tr.Observe("h", fmt.Sprintf("fake%d", i), Sample{Client: addr(i), URI: "/"})
	}
	var kept *Summary
	for _, s := range tr.Top("h", 500) {
		if s.ID == "bad" {
			kept = &s
		}
	}
	if kept == nil || kept.Penalty != 125 || kept.Blocked != 0 {
		t.Fatalf("idle swarm with a penalty: %+v", kept)
	}
}
