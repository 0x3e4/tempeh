package swarm

import (
	"fmt"
	"testing"
	"time"
)

func exchange(a, b *Tracker, now time.Time) {
	for _, e := range a.Export(now) {
		b.Import(e.Key, [][]byte{e.Value}, 0, now)
	}
}

func TestShare(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a, b := NewTracker(1000, 10*time.Minute), NewTracker(1000, 10*time.Minute)
	for _, tr := range []*Tracker{a, b} {
		tr.now = func() time.Time { return now }
		tr.Share()
	}
	for i := range 500 {
		a.Observe("example.com", "0123456789ab", Sample{Client: addr(i), URI: fmt.Sprintf("/p/%d", i),
			Family: "Chrome", JA4: "t13d1516h2_x", UA: "Mozilla/5.0"})
	}
	a.Judge("example.com", "0123456789ab", true, 30)
	exchange(a, b, now)

	// b lists the swarm only a has seen, with a's numbers.
	top := b.Top("", 10)
	if len(top) != 1 || top[0].Family != "Chrome" || top[0].Rate1m != 500 || top[0].Penalty != 30 {
		t.Fatalf("top on b: %+v", top)
	}
	if ips := top[0].IPs1m; ips < 400 || ips > 600 {
		t.Errorf("ips %d, want about 500", ips)
	}

	// The same clients on b count once, new ones add up.
	var st Stats
	for i := range 500 {
		st = b.Observe("example.com", "0123456789ab", Sample{Client: addr(i), URI: fmt.Sprintf("/p/%d", i)})
	}
	if st.Rate1m != 1000 || st.IPs1m < 400 || st.IPs1m > 600 || st.URIs1m > 600 {
		t.Errorf("same clients on both: %+v", st)
	}
	for i := 500; i < 1000; i++ {
		st = b.Observe("example.com", "0123456789ab", Sample{Client: addr(i), URI: fmt.Sprintf("/p/%d", i)})
	}
	if st.IPs1m < 800 || st.IPs1m > 1200 {
		t.Errorf("ips %d, want about 1000", st.IPs1m)
	}
	if st.Blocked < 0.0006 || st.Blocked > 0.0007 {
		t.Errorf("blocked share %v, want 1/1500", st.Blocked)
	}

	// Garbage from another worker is ignored.
	b.Import("ffffffffffff@example.com", [][]byte{[]byte("x")}, 0, now)
	b.Import("no host", nil, 0, now)
	if len(b.Top("", 10)) != 1 {
		t.Errorf("garbage made a swarm")
	}

	// Once nobody sends anything and the penalty is gone, it drops out.
	now = now.Add(2 * time.Hour)
	if top := b.Top("", 10); len(top) != 0 {
		t.Errorf("idle swarm still listed: %+v", top)
	}
}

func TestEncodeEntry(t *testing.T) {
	e := &entry{minute: 7, penalty: 2.5, penaltyAt: 99, family: "Firefox", ja4: "j", ua: "u"}
	e.cur.requests, e.prev.cost = 3, 4
	e.cur.ips.add(hash([]byte("a")))
	var d entry
	if !decodeEntry(encodeEntry(e), &d) {
		t.Fatal("does not decode")
	}
	if d.minute != 7 || d.penalty != 2.5 || d.penaltyAt != 99 || d.family != "Firefox" || d.ua != "u" ||
		d.cur.requests != 3 || d.prev.cost != 4 || d.cur.ips != e.cur.ips {
		t.Errorf("decoded %+v", d)
	}
	if decodeEntry(encodeEntry(e)[:100], &d) {
		t.Error("a cut value decodes")
	}
}
