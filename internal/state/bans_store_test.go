package state

import (
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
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

	// A removal as the first change after a loss lifts that ban only. b,
	// which finds the loss after it, gives the ban back with the rest; a
	// takes it out again.
	st.m, st.ver = map[string]string{}, 0
	if ok, err := a.Remove(keep.ID); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	b.Refresh() // the version starts anew at random: b finds the loss too
	if _, back := st.m[banField+keep.ID]; !back {
		t.Fatal("b did not give the ban back: the test shows nothing")
	}
	a.Refresh()
	b.Refresh()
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

// Every table sees a loss for itself, whoever writes first after it: the
// worker that writes first gives the store its table, the others give it
// what it lacks of theirs (not their older values), and nobody drops what
// the first writer did not have.
func TestStoreLossOtherWriterFirst(t *testing.T) {
	t.Run("bans", func(t *testing.T) {
		st := &memStore{m: map[string]string{}}
		a, _ := NewBans("")
		b, _ := NewBans("")
		a.Share(st)
		b.Share(st)
		a.Add("ip", "192.0.2.1", "operator", 0)
		b.Refresh()
		b.Add("ip", "192.0.2.2", "operator", 0) // a has not read it yet
		st.m, st.ver = map[string]string{}, 0
		a.Add("ip", "192.0.2.3", "operator", 0) // a writes first
		b.Refresh()
		a.Refresh()
		for i, w := range []*Bans{a, b} {
			for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
				if !bannedAt(w, ip) {
					t.Errorf("worker %d lacks the ban of %s", i, ip)
				}
			}
		}
	})
	t.Run("modes", func(t *testing.T) {
		st := &memStore{m: map[string]string{}}
		a, _ := NewRuleModes("")
		b, _ := NewRuleModes("")
		a.Share(st)
		b.Share(st)
		a.Set("r1", engine.ModeEnforce)
		b.Refresh()
		b.Set("r2", engine.ModeOff)
		st.m, st.ver = map[string]string{}, 0
		a.Set("r1", engine.ModeShadow) // a writes first, and changes r1
		b.Refresh()
		a.Refresh()
		for i, w := range []*RuleModes{a, b} {
			if m := w.All(); m["r1"] != engine.ModeShadow || m["r2"] != engine.ModeOff {
				t.Errorf("worker %d: %v", i, m)
			}
		}
	})
	t.Run("records", func(t *testing.T) {
		st := &memStore{m: map[string]string{}}
		a, _ := NewTokens("")
		b, _ := NewTokens("")
		a.Share(st)
		b.Share(st)
		now := time.Now()
		_, id1, h1 := NewToken()
		a.Add(TokenEntry{ID: id1, Name: "grafana", Role: "viewer", Hash: h1, Added: now})
		b.Refresh()
		_, id2, h2 := NewToken()
		b.Add(TokenEntry{ID: id2, Name: "ci", Role: "operator", Hash: h2, Added: now})
		st.m, st.ver = map[string]string{}, 0
		_, id3, h3 := NewToken()
		a.Add(TokenEntry{ID: id3, Name: "backup", Role: "viewer", Hash: h3, Added: now})
		b.Refresh()
		a.Refresh()
		for i, w := range []*Tokens{a, b} {
			if n := len(w.List()); n != 3 {
				t.Errorf("worker %d holds %d tokens, want 3", i, n)
			}
		}
		// A revocation right after a loss holds, even when a worker that
		// finds the loss later gives the token back.
		st.m, st.ver = map[string]string{}, 0
		if ok, err := a.Remove(id1); !ok || err != nil {
			t.Fatalf("revoke: %v %v", ok, err)
		}
		b.Refresh()
		if _, back := st.m[id1]; !back {
			t.Fatal("b did not give the token back: the test shows nothing")
		}
		a.Refresh()
		b.Refresh()
		for i, w := range []*Tokens{a, b} {
			for _, e := range w.List() {
				if e.ID == id1 {
					t.Errorf("worker %d still holds the revoked token", i)
				}
			}
		}
		// A token set again with another value is a new entry: kept.
		_, id4, h4 := NewToken()
		a.Add(TokenEntry{ID: id4, Name: "new", Role: "viewer", Hash: h4, Added: now})
		a.Refresh()
		if n := len(a.List()); n != 3 {
			t.Errorf("a holds %d tokens, want 3", n)
		}
	})
}

// A mode reset right after a loss and then set back to the same value is
// set on purpose: the tomb of the reset does not take it out again.
func TestTombForgottenOnSetAgain(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	a, _ := NewRuleModes("")
	a.Share(st)
	a.Set("r1", engine.ModeOff)
	st.m, st.ver = map[string]string{}, 0
	a.Refresh() // finds the loss
	if err := a.Set("r1", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.Set("r1", engine.ModeOff); err != nil {
		t.Fatal(err)
	}
	a.Refresh()
	if a.All()["r1"] != engine.ModeOff || st.m["r1"] != string(engine.ModeOff) {
		t.Errorf("set back after a reset: %v, store %v", a.All(), st.m)
	}
}

// A ban's country reaches the other workers through the store.
func TestBanCountryShared(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	a, _ := NewBans("")
	b, _ := NewBans("")
	a.Share(st)
	b.Share(st)
	if _, err := a.AddFrom("ip", "203.0.113.7", "", "AT", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(); err != nil {
		t.Fatal(err)
	}
	list := b.List()
	if len(list) != 1 || list[0].Country != "AT" {
		t.Errorf("the other worker's bans: %+v", list)
	}
}

// racingStore lets another worker write a field just before a DeleteIf.
type racingStore struct {
	*memStore
	before func()
}

func (s *racingStore) DeleteIf(p ...string) error {
	if f := s.before; f != nil {
		s.before = nil
		f()
	}
	return s.memStore.DeleteIf(p...)
}

// A checked removal takes out only the entry its check saw: one another
// worker wrote in its place a moment before is judged again, and kept
// where the check refuses it.
func TestBypassRemoveCheckedRace(t *testing.T) {
	st := &racingStore{memStore: &memStore{m: map[string]string{}}}
	w, _ := NewBypasses("")
	if err := w.Share(st); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Hour)
	if err := w.Set(Bypass{Host: "shop.example.com", Mode: ModeWait, Reason: "MCP: launch", Until: until}); err != nil {
		t.Fatal(err)
	}
	person, _ := json.Marshal(Bypass{Host: "shop.example.com", Mode: ModeAttack, Reason: "by hand", Until: until})
	st.before = func() { _ = st.memStore.Put("shop.example.com", string(person)) }
	refused := errors.New("a person's")
	check := func(host string) func(map[string]Bypass) error {
		return func(m map[string]Bypass) error {
			if e, ok := m[host]; ok && !strings.HasPrefix(e.Reason, "MCP: ") {
				return refused
			}
			return nil
		}
	}
	if _, err := w.RemoveChecked("shop.example.com", check("shop.example.com")); !errors.Is(err, refused) {
		t.Fatalf("removed: %v", err)
	}
	if e, ok := w.Active("shop.example.com"); !ok || e.Reason != "by hand" {
		t.Fatalf("the person's attack mode is gone: %+v %v", e, ok)
	}
	// Unraced, the MCP client's own entry goes.
	_ = w.Set(Bypass{Host: "blog.example.com", Mode: ModeWait, Reason: "MCP: launch", Until: until})
	if found, err := w.RemoveChecked("blog.example.com", check("blog.example.com")); err != nil || !found {
		t.Fatalf("%v %v", found, err)
	}
	if _, ok := w.Active("blog.example.com"); ok {
		t.Fatal("not removed")
	}
}
