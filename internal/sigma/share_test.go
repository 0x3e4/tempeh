package sigma

import (
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// Two workers each see part of a client's attempts; with the counts
// shared, the one that sees the third acts on it.
func TestCorrelationShared(t *testing.T) {
	rules, _ := loadLinked(t, strings.ReplaceAll(loginRules, "corr-login", "corr-login-shared"))
	c := rules["corr-login-shared"].(*correlation)
	a, b := newCorrState(c.def, c.timespan), newCorrState(c.def, c.timespan)
	t0 := time.Now()
	r := from("203.0.113.20", "/wp-login.php", t0)
	group := c.groupOf(r)
	a.add(c, group, []int{0}, "", t0, false)
	a.add(c, group, []int{0}, "", t0.Add(time.Second), false)
	if n := b.add(c, group, []int{0}, "", t0.Add(2*time.Second), true); n != 1 {
		t.Fatalf("worker b alone counts %d", n)
	}
	// What a hands the cluster, b takes in.
	var w corrGroup
	if !w.decode(a.groups[group].encode()) {
		t.Fatal("decode")
	}
	o := &corrGroup{}
	o.merge(&w)
	b.groups[group] = &corrGroup{others: o}
	if n := b.add(c, group, []int{0}, "", t0.Add(2*time.Second), false); n != 3 || !c.cond.holds(n) {
		t.Errorf("worker b with a's counts: %d", n)
	}
}

// The table: what changed goes out under the definition's id, and what
// comes in lands in the same correlation's group.
func TestCorrelationTable(t *testing.T) {
	ShareCorrelations()
	rules, _ := loadLinked(t, strings.ReplaceAll(loginRules, "corr-login", "corr-login-table"))
	c := rules["corr-login-table"].(*correlation)
	t0 := time.Now()
	for i := range 2 {
		c.Eval(from("203.0.113.21", "/wp-login.php", t0.Add(time.Duration(i)*time.Second)), engine.PhaseRequest)
	}
	var key string
	var val []byte
	for _, e := range Correlations.Export(t0) {
		if strings.HasPrefix(e.Key, c.state.id+"|") {
			key, val = e.Key, e.Value
		}
	}
	if key == "" {
		t.Fatal("nothing exported")
	}
	if len(Correlations.Export(t0)) != 0 {
		t.Error("exported twice")
	}
	// Another worker's two attempts of the same client.
	Correlations.Import(key, [][]byte{val}, 0, t0)
	res, _ := c.Eval(from("203.0.113.21", "/wp-login.php", t0.Add(3*time.Second)), engine.PhaseRequest)
	if res != engine.True {
		t.Error("the other worker's counts were not added")
	}
	// Junk from the cluster is ignored.
	Correlations.Import(key, [][]byte{[]byte("junk")}, 0, t0)
	Correlations.Import("unknown|x", [][]byte{val}, 0, t0)
}

func FuzzDecodeCorrGroup(f *testing.F) {
	g := &corrGroup{touched: 5, last: []int64{1, 2}}
	g.buckets[3] = corrBucket{id: 3, count: 2, values: map[uint64]struct{}{7: {}}}
	f.Add(g.encode())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		var w corrGroup
		if !w.decode(b) {
			return
		}
		var again corrGroup
		if !again.decode(w.encode()) {
			t.Fatal("what decode read does not decode again")
		}
		o := &corrGroup{}
		o.merge(&w)
		o.total("event_count", 10)
		o.total("value_count", 10)
	})
}
