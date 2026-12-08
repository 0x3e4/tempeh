package stats

import (
	"testing"
	"time"
)

// The key exchanges count by kind in the totals, each step, the window
// before, the days and a minute kept; the groups are a table. Requests
// without TLS ended by tempeh are in none.
func TestKex(t *testing.T) {
	now := noon(0)
	a := worker(t, "", nil, &now)
	tlsObs := func(group string, pq, offered bool) Observation {
		o := seen(now, "allow", 0)
		o.TLSGroup, o.TLSPQ, o.TLSPQOffered = group, pq, offered
		return o
	}
	a.Add(tlsObs("X25519MLKEM768", true, true))
	a.Add(tlsObs("X25519MLKEM768", true, true))
	a.Add(tlsObs("x25519", false, true))
	a.Add(tlsObs("x25519", false, false))
	a.Add(seen(now, "allow", 0)) // no TLS of its own

	rep := a.Query(time.Hour, time.Hour, 5)
	if rep.Totals["tls_pq"] != 2 || rep.Totals["tls_pq_offered"] != 1 || rep.Totals["tls_classical"] != 1 {
		t.Errorf("totals %v", rep.Totals)
	}
	if p := rep.Series[len(rep.Series)-1]; p.TLSPQ != 2 || p.TLSPQOffered != 1 || p.TLSClassical != 1 {
		t.Errorf("step %+v", p)
	}
	if g := rep.Top[TLSGroups]; len(g) != 2 || g[0] != (KV{"X25519MLKEM768", 2}) {
		t.Errorf("groups %v", g)
	}
	all, _ := a.QueryAll("", 5)
	if all.Totals["tls_pq"] != 2 || all.Series[0].TLSClassical != 1 {
		t.Errorf("days %v", all.Totals)
	}

	data, ok := a.Minute(now.Unix() / 60)
	if !ok {
		t.Fatal("not kept")
	}
	b := New(time.Hour, 8)
	b.now = a.now
	if err := b.RestoreMinute(data); err != nil {
		t.Fatal(err)
	}
	if r := b.Query(time.Hour, time.Hour, 5); r.Totals["tls_pq"] != 2 || r.Totals["tls_classical"] != 1 {
		t.Errorf("kept %v", r.Totals)
	}
	now = now.Add(time.Hour)
	if p := a.Previous(time.Hour); p == nil || p.Totals["tls_pq"] != 2 {
		t.Errorf("window before %+v", p)
	}
}
