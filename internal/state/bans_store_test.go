package state

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

func bannedAt(b *Bans, addr string) bool {
	return b.Find(Identity{Addr: netip.MustParseAddr(addr)}) != nil
}

// Regression: while Redis has not answered, bans are refused (503) rather
// than made in this worker's file alone, which the store, holding the other
// workers' bans, would replace once it answers.
func TestBansWaitForTheirStore(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	other, _ := NewBans("")
	if err := other.Share(st); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Add("ip", "192.0.2.1", "", 0); err != nil {
		t.Fatal(err)
	}

	w, err := NewBans(filepath.Join(t.TempDir(), "bans.json"))
	if err != nil {
		t.Fatal(err)
	}
	w.Pend()
	if _, err := w.Add("ip", "203.0.113.9", "", 0); !errors.Is(err, ErrNotShared) {
		t.Fatalf("a ban before the store answered: %v", err)
	}
	if err := w.Prune(); err != nil {
		t.Fatalf("prune while waiting: %v", err)
	}
	if err := w.Share(st); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Add("ip", "203.0.113.9", "", 0); err != nil {
		t.Fatalf("a ban once shared: %v", err)
	}
	other.Refresh()
	if !bannedAt(w, "192.0.2.1") || !bannedAt(w, "203.0.113.9") || !bannedAt(other, "203.0.113.9") {
		t.Fatal("the bans are not shared")
	}
}

// Regression: when Redis lost its data, the first change a worker makes
// gives the store this worker's bans back before it, as a refresh would.
// Before, the change was all the store held, and every other ban was lifted
// on every worker.
func TestBansStoreLossThenChange(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	a, _ := NewBans("")
	b, _ := NewBans("")
	a.Share(st)
	b.Share(st)
	a.Add("cidr", "198.51.100.0/24", "operator", 0)
	keep, _ := a.Add("ip", "192.0.2.50", "operator", 0)
	b.Refresh()

	st.m, st.ver = map[string]string{}, 0 // Redis restarted without its data
	if _, err := a.Add("ip", "203.0.113.77", "repeat offender", time.Hour); err != nil {
		t.Fatal(err)
	}
	a.Refresh()
	b.Refresh()
	for _, w := range []*Bans{a, b} {
		if !bannedAt(w, "198.51.100.5") || !bannedAt(w, "192.0.2.50") || !bannedAt(w, "203.0.113.77") {
			t.Fatalf("bans after the loss and a new ban: %d", len(w.List()))
		}
	}

	// A removal as the first change after a loss lifts that ban only.
	st.m, st.ver = map[string]string{}, 0
	if ok, err := a.Remove(keep.ID); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	b.Refresh() // the version starts anew at random: it does not meet b's old one
	fresh, _ := NewBans("")
	fresh.Share(st) // a worker that starts now sees what the store holds
	for _, w := range []*Bans{a, b, fresh} {
		if !bannedAt(w, "198.51.100.5") || !bannedAt(w, "203.0.113.77") || bannedAt(w, "192.0.2.50") {
			t.Fatalf("bans after the loss and a removal: %d", len(w.List()))
		}
	}
}

// Rule modes wait for their store like bans, and a change after the store
// lost its data keeps the other overrides: an enforce someone chose would
// otherwise fall back to the rule's shadow mode on every worker.
func TestRuleModesWaitAndSurviveLoss(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	w, _ := NewRuleModes(filepath.Join(t.TempDir(), "modes.json"))
	w.Pend()
	if err := w.Set("r1", engine.ModeEnforce); !errors.Is(err, ErrNotShared) {
		t.Fatalf("a mode before the store answered: %v", err)
	}
	if err := w.Share(st); err != nil {
		t.Fatal(err)
	}
	if err := w.Set("r1", engine.ModeEnforce); err != nil {
		t.Fatal(err)
	}
	other, _ := NewRuleModes("")
	other.Share(st)

	st.m, st.ver = map[string]string{}, 0
	if err := w.Set("r2", engine.ModeOff); err != nil {
		t.Fatal(err)
	}
	other.Refresh()
	for _, r := range []*RuleModes{w, other} {
		if m := r.All(); m["r1"] != engine.ModeEnforce || m["r2"] != engine.ModeOff {
			t.Fatalf("modes after the loss and a change: %v", m)
		}
	}
}

// The same for bypasses.
func TestBypassStoreLossThenChange(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	w, _ := NewBypasses("")
	if err := w.Share(st); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Hour)
	w.Set(Bypass{Host: "shop.example.com", Until: until})
	st.m, st.ver = map[string]string{}, 0
	if err := w.Set(Bypass{Host: "www.example.com", Until: until}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"shop.example.com", "www.example.com"} {
		if _, ok := w.Active(h); !ok {
			t.Errorf("bypass for %s gone after the loss and a change", h)
		}
		if _, there := st.m[h]; !there {
			t.Errorf("the store lacks the bypass for %s", h)
		}
	}
}

// The same for the record tables (tokens, bypasses, hosts, routes,
// offenders): a change after the store lost its data does not truncate the
// table to that change.
func TestRecordsStoreLossThenChange(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	w, _ := NewTokens(filepath.Join(t.TempDir(), "tokens.json"))
	if err := w.Share(st); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	first, id1, hash1 := NewToken()
	w.Add(TokenEntry{ID: id1, Name: "grafana", Role: "viewer", Hash: hash1, Added: now})

	st.m, st.ver = map[string]string{}, 0
	second, id2, hash2 := NewToken()
	if err := w.Add(TokenEntry{ID: id2, Name: "ci", Role: "operator", Hash: hash2, Added: now}); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.Match(first, now); !ok {
		t.Error("a change after the loss dropped the other token")
	}
	if _, ok := w.Match(second, now); !ok {
		t.Error("the change was lost")
	}
	if _, there := st.m[id1]; !there {
		t.Error("the store did not get the other token back")
	}
}
