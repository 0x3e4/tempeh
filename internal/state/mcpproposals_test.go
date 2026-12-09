package state

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func proposal(grant, target, value string) MCPProposal {
	return MCPProposal{Grant: grant, User: "ada", Owner: "user:ada", Client: "client.example.com",
		Kind: "rule_mode", Target: target, Value: value, Base: "enforce", Reason: "too many false positives"}
}

// A proposal waits for a person, once: the same one again is that one, a
// grant has at most five waiting and makes at most twenty an hour, and
// one nobody decided in time expires and is gone a day later.
func TestMCPProposalLimits(t *testing.T) {
	s, _ := newMCP(t)
	now := time.Now()
	s.now = func() time.Time { return now }

	p, existed, err := s.Propose(proposal("g1", "r1", "shadow"))
	if err != nil || existed || len(p.ID) != 16 || p.State != ProposalOpen || !p.Expires.Equal(now.Add(MCPProposalTTL)) {
		t.Fatalf("propose: %+v %v %v", p, existed, err)
	}
	again, existed, err := s.Propose(proposal("g1", "r1", "shadow"))
	if err != nil || !existed || again.ID != p.ID {
		t.Fatalf("the same again: %+v %v %v", again, existed, err)
	}
	if other, existed, _ := s.Propose(proposal("g2", "r1", "shadow")); existed || other.ID == p.ID {
		t.Fatal("another grant's proposal is its own")
	}
	for i := 2; i <= maxProposalsOpen; i++ {
		if _, _, err := s.Propose(proposal("g1", fmt.Sprint("r", i), "shadow")); err != nil {
			t.Fatalf("proposal %d: %v", i, err)
		}
	}
	if _, _, err := s.Propose(proposal("g1", "r9", "shadow")); !errors.Is(err, ErrProposalLimit) {
		t.Fatalf("a sixth waiting: %v", err)
	}
	// Decided ones no longer wait, but still count for the hour.
	for _, e := range s.Proposals() {
		if e.Grant == "g1" {
			if _, err := s.Decide(e.ID, "ada", false, "", nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	made := maxProposalsOpen
	for ; made < maxProposalsHour; made++ {
		target := fmt.Sprint("s", made)
		pr, _, err := s.Propose(proposal("g1", target, "off"))
		if err != nil {
			t.Fatalf("proposal %d: %v", made, err)
		}
		if _, err := s.Decide(pr.ID, "ada", false, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Propose(proposal("g1", "t", "off")); !errors.Is(err, ErrProposalLimit) {
		t.Fatalf("a 21st in the hour: %v", err)
	}
	now = now.Add(time.Hour + time.Second)
	if _, _, err := s.Propose(proposal("g1", "t", "off")); err != nil {
		t.Fatalf("an hour later: %v", err)
	}

	// Expired: shown so, never decided, gone a day later.
	x, _, _ := s.Propose(proposal("g3", "r1", "off"))
	now = now.Add(MCPProposalTTL)
	if got, _ := s.Proposal(x.ID); got.State != ProposalExpired || got.Open(now) {
		t.Fatalf("expired: %+v", got)
	}
	if _, err := s.Decide(x.ID, "ada", true, "", nil); !errors.Is(err, ErrProposalGone) {
		t.Fatalf("an expired one confirmed: %v", err)
	}
	now = now.Add(mcpProposalKept + time.Second)
	if _, found := s.Proposal(x.ID); found {
		t.Fatal("kept more than a day")
	}
	if _, found := s.Proposal("../../etc/pass"); found {
		t.Fatal("a malformed id")
	}
}

// A proposal is decided once: confirmed (applying, then made or failed) or
// rejected, never both; a check refusing leaves it open; one left half
// made shows as failed.
func TestMCPProposalDecideOnce(t *testing.T) {
	s, _ := newMCP(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	p, _, _ := s.Propose(proposal("g1", "r1", "shadow"))

	refused := errors.New("not you")
	if _, err := s.Decide(p.ID, "bob", true, "", func(MCPProposal) error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("check: %v", err)
	}
	if got, _ := s.Proposal(p.ID); got.State != ProposalOpen {
		t.Fatalf("a refused confirmation changed it: %+v", got)
	}
	took, err := s.Decide(p.ID, "ada", true, "", nil)
	if err != nil || took.State != ProposalApplying || took.DecidedBy != "ada" || !took.Decided.Equal(now) {
		t.Fatalf("confirm: %+v %v", took, err)
	}
	if _, err := s.Decide(p.ID, "ada", false, "", nil); !errors.Is(err, ErrProposalGone) {
		t.Fatalf("rejected after confirming: %v", err)
	}
	if done, err := s.Finish(p.ID, true, ""); err != nil || done.State != ProposalConfirmed {
		t.Fatalf("finish: %+v %v", done, err)
	}
	if _, err := s.Finish(p.ID, false, "again"); !errors.Is(err, ErrProposalGone) {
		t.Fatalf("finished twice: %v", err)
	}

	q, _, _ := s.Propose(proposal("g1", "r2", "off"))
	if _, err := s.Decide(q.ID, "ada", true, "", nil); err != nil {
		t.Fatal(err)
	}
	now = now.Add(mcpProposalApply + time.Second)
	if got, _ := s.Proposal(q.ID); got.State != ProposalFailed || got.Note == "" {
		t.Fatalf("left half made: %+v", got)
	}

	// Many at once, on two workers sharing the file: one decision.
	dir := t.TempDir()
	in := func(n string) string { return filepath.Join(dir, n) }
	a, _ := NewMCP(in)
	b, _ := NewMCP(in)
	r, _, _ := a.Propose(proposal("g1", "r1", "shadow"))
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := a
			if i%2 == 1 {
				w = b
			}
			if _, err := w.Decide(r.ID, "ada", i%3 == 0, "", nil); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d decisions", wins.Load())
	}
}

// With Redis, a proposal is claimed before it is decided: a worker that
// lost the claim decides nothing, though its copy still says open.
func TestMCPProposalClaim(t *testing.T) {
	stores := map[string]*memStore{}
	set := func(n string) Store {
		if stores[n] == nil {
			stores[n] = &memStore{m: map[string]string{}}
		}
		return stores[n]
	}
	claimed := map[string]bool{}
	var mu sync.Mutex
	claim := func(name string, _ time.Time) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if claimed[name] {
			return false, nil
		}
		claimed[name] = true
		return true, nil
	}
	a, _ := NewMCP(nil)
	b, _ := NewMCP(nil)
	a.Claim, b.Claim = claim, claim
	if err := a.Share(set); err != nil {
		t.Fatal(err)
	}
	if err := b.Share(set); err != nil {
		t.Fatal(err)
	}
	if stores["mcp_proposals"] == nil {
		t.Fatal("the proposals are not shared")
	}
	p, _, err := a.Propose(proposal("g1", "r1", "shadow"))
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Refresh()
	if _, err := a.Decide(p.ID, "ada", true, "", nil); err != nil {
		t.Fatal(err)
	}
	if !claimed[mcpProposalPrefix+p.ID] {
		t.Fatal("not claimed")
	}
	if _, err := b.Decide(p.ID, "carol", false, "", nil); !errors.Is(err, ErrProposalGone) {
		t.Fatalf("decided twice across hosts: %v", err)
	}
}

// A full table makes room with the oldest decided proposal; when every
// one waits, it refuses.
func TestMCPProposalTableFull(t *testing.T) {
	s, _ := newMCP(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	s.proposals.max = 3
	first, _, _ := s.Propose(proposal("g1", "r1", "shadow"))
	_, _ = s.Decide(first.ID, "ada", false, "", nil)
	now = now.Add(time.Second)
	for _, g := range []string{"g2", "g3"} {
		if _, _, err := s.Propose(proposal(g, "r1", "shadow")); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(time.Second)
	if _, _, err := s.Propose(proposal("g4", "r1", "shadow")); err != nil {
		t.Fatalf("room from a decided one: %v", err)
	}
	if _, found := s.Proposal(first.ID); found {
		t.Fatal("the decided one stayed")
	}
	if _, _, err := s.Propose(proposal("g5", "r1", "shadow")); !errors.Is(err, ErrProposalsFull) {
		t.Fatalf("all waiting: %v", err)
	}
}

// A person has at most 20 proposals waiting, whatever clients they
// allowed; and a confirmation its check refused takes no claim, so the
// proposal can still be decided.
func TestMCPProposalOwnerCapAndClaim(t *testing.T) {
	s, _ := newMCP(t)
	for i := range maxProposalsOwner {
		if _, _, err := s.Propose(proposal(fmt.Sprint("g", i/maxProposalsOpen), fmt.Sprint("r", i), "off")); err != nil {
			t.Fatalf("proposal %d: %v", i, err)
		}
	}
	if _, _, err := s.Propose(proposal("g-new", "r", "off")); !errors.Is(err, ErrProposalLimit) {
		t.Fatalf("a 21st waiting for one person: %v", err)
	}
	other := proposal("g-other", "r", "off")
	other.User, other.Owner = "bob", "user:bob"
	if _, _, err := s.Propose(other); err != nil {
		t.Fatalf("another person: %v", err)
	}

	claimed := map[string]bool{}
	s.Claim = func(name string, _ time.Time) (bool, error) {
		if claimed[name] {
			return false, nil
		}
		claimed[name] = true
		return true, nil
	}
	p := s.Proposals()[0]
	if _, err := s.Decide(p.ID, "ada", true, "", func(MCPProposal) error { return errors.New("no") }); err == nil {
		t.Fatal("refused check")
	}
	if claimed[mcpProposalPrefix+p.ID] {
		t.Fatal("a refused confirmation took the claim")
	}
	if _, err := s.Decide(p.ID, "ada", false, "", nil); err != nil {
		t.Fatalf("decided after a refused confirmation: %v", err)
	}
}
