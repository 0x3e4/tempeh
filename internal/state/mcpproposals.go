package state

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"
)

// MCPProposal is a change an MCP client proposed: tempeh makes it only
// when a person confirms it on the dashboard, as that person, and never
// when nobody does. Reason is the client's own text, never trusted.
type MCPProposal struct {
	ID     string `json:"id"`              // 16 hex digits
	Grant  string `json:"grant"`           // the grant that proposed it
	User   string `json:"user"`            // whose grant, as the dashboard names them
	Owner  string `json:"owner,omitempty"` // whose grant, stably (MCPGrant.Owner)
	Client string `json:"client"`          // the client, as the dashboard names it
	Kind   string `json:"kind"`            // what kind of change: "rule_mode"
	Target string `json:"target"`          // what it changes: the rule's id
	Value  string `json:"value"`           // what to: the mode, or a new rule's YAML
	// Base is what the target was when the client proposed it: if it is
	// otherwise by the time someone confirms, the proposal is stale and
	// tempeh does not make it.
	Base      string    `json:"base"`
	Reason    string    `json:"reason,omitempty"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"` // open until then
	State     string    `json:"state"`
	Decided   time.Time `json:"decided,omitzero"`
	DecidedBy string    `json:"decided_by,omitempty"`
	Note      string    `json:"note,omitempty"` // why it failed, or what the person said rejecting it
}

// The states of a proposal.
const (
	ProposalOpen      = "open"      // waits for a person
	ProposalApplying  = "applying"  // confirmed, being made
	ProposalConfirmed = "confirmed" // made
	ProposalRejected  = "rejected"
	ProposalExpired   = "expired" // nobody decided in time (shown, never kept as such)
	ProposalFailed    = "failed"  // confirmed, but tempeh could not make it
)

const (
	// MCPProposalTTL is how long a proposal waits for a person.
	MCPProposalTTL = 30 * time.Minute
	// mcpProposalKept is how long a decided or expired proposal is kept,
	// to be seen on the dashboard and asked about by its client.
	mcpProposalKept   = 24 * time.Hour
	maxMCPProposals   = 200
	maxProposalsOpen  = 5  // open at once, per grant
	maxProposalsOwner = 20 // open at once, per person, whatever clients they allowed
	maxProposalsHour  = 20 // made in an hour, per grant
	mcpProposalApply  = 2 * time.Minute
	mcpProposalPrefix = "mcp-proposal:"
)

var (
	// ErrProposalLimit: the client has too many proposals waiting, or made
	// too many this hour.
	ErrProposalLimit = errors.New("too many proposals from this client: wait until a person decides those it made")
	// ErrProposalGone: no such proposal, or nobody decided it in time.
	ErrProposalGone = errors.New("no such proposal open: it was decided, or it ran out")
	// ErrProposalsFull: as many proposals wait as tempeh keeps.
	ErrProposalsFull = errors.New("too many proposals wait for a person: decide some on the dashboard first")
)

func validProposalState(s string) bool {
	switch s {
	case ProposalOpen, ProposalApplying, ProposalConfirmed, ProposalRejected, ProposalFailed:
		return true
	}
	return false
}

func validProposal(id string, p MCPProposal) bool {
	return p.ID == id && len(id) == 16 && p.Grant != "" && p.Kind != "" && p.Target != "" &&
		!p.Created.IsZero() && !p.Expires.IsZero() && validProposalState(p.State)
}

// ended: an open proposal past its time and the time it is kept, or a
// decided one kept long enough.
func (p MCPProposal) ended(now time.Time) bool {
	if p.State == ProposalOpen || p.Decided.IsZero() {
		return now.Sub(p.Expires) > mcpProposalKept
	}
	return now.Sub(p.Decided) > mcpProposalKept
}

// view is p as it stands at now: an open proposal past its time has
// expired, and one left half made (its worker stopped) failed.
func (p MCPProposal) view(now time.Time) MCPProposal {
	switch {
	case p.State == ProposalOpen && !now.Before(p.Expires):
		p.State = ProposalExpired
	case p.State == ProposalApplying && now.Sub(p.Decided) > mcpProposalApply:
		p.State, p.Note = ProposalFailed, "interrupted while it was made: look whether the change is there"
	}
	return p
}

// owner is whose client proposed it, stably, as MCPGrant.owner.
func (p MCPProposal) owner() string {
	if p.Owner != "" {
		return p.Owner
	}
	return strings.ToLower(p.User)
}

// Open reports whether p waits for a person at now.
func (p MCPProposal) Open(now time.Time) bool {
	return p.State == ProposalOpen && now.Before(p.Expires)
}

// Propose keeps a new proposal, open for MCPProposalTTL. The same change
// from the same grant while one waits is that one (existed). A grant has
// at most 5 waiting and makes at most 20 an hour (counted from the
// proposals kept), a person 20 waiting across their clients; when the
// table is full, the oldest decided proposal makes room, and if every one
// waits, Propose refuses. Across hosts the bounds are read before the
// write, without a claim: two hosts at once may pass one more.
func (s *MCP) Propose(p MCPProposal) (out MCPProposal, existed bool, err error) {
	now := s.now()
	p.ID = newGrantID()
	p.Created, p.Expires, p.State = now, now.Add(MCPProposalTTL), ProposalOpen
	p.Decided, p.DecidedBy, p.Note = time.Time{}, "", ""
	values := map[string]MCPProposal{p.ID: p}
	err = s.proposals.change(func(m map[string]MCPProposal) ([]string, []string, error) {
		del := dropEnded(m, func(e MCPProposal) bool { return e.ended(now) })
		open, hour, theirs := 0, 0, 0
		for _, e := range m {
			if e.Open(now) && e.owner() == p.owner() {
				theirs++
			}
			if e.Grant != p.Grant {
				continue
			}
			if e.Open(now) {
				if e.Kind == p.Kind && e.Target == p.Target && e.Value == p.Value {
					out, existed = e, true
					return nil, del, nil
				}
				open++
			}
			if now.Sub(e.Created) < time.Hour {
				hour++
			}
		}
		if open >= maxProposalsOpen || hour >= maxProposalsHour || theirs >= maxProposalsOwner {
			return nil, del, ErrProposalLimit
		}
		if len(m) >= s.proposals.max {
			oldest := ""
			for k, e := range m {
				if !e.Open(now) && e.State != ProposalApplying && (oldest == "" || e.Created.Before(m[oldest].Created)) {
					oldest = k
				}
			}
			if oldest == "" {
				return nil, del, ErrProposalsFull
			}
			delete(m, oldest)
			del = append(del, oldest)
		}
		m[p.ID] = p
		return []string{p.ID}, del, nil
	}, values)
	if err != nil || existed {
		return out, existed, err
	}
	return p, false, nil
}

// Proposals lists the proposals kept, newest first, as they stand now.
func (s *MCP) Proposals() []MCPProposal {
	if s == nil {
		return nil
	}
	now := s.now()
	out := make([]MCPProposal, 0)
	for _, p := range s.proposals.Snapshot() {
		if !p.ended(now) {
			out = append(out, p.view(now))
		}
	}
	slices.SortFunc(out, func(a, b MCPProposal) int { return b.Created.Compare(a.Created) })
	return out
}

// Proposal returns one proposal as it stands now.
func (s *MCP) Proposal(id string) (MCPProposal, bool) {
	if s == nil || len(id) != 16 {
		return MCPProposal{}, false
	}
	if _, err := hex.DecodeString(id); err != nil {
		return MCPProposal{}, false // never a reload for what cannot be an id
	}
	p, ok := s.proposals.Snapshot()[id]
	if !ok {
		_ = s.proposals.Reload()
		p, ok = s.proposals.Snapshot()[id]
	}
	if !ok || p.ended(s.now()) {
		return MCPProposal{}, false
	}
	return p.view(s.now()), true
}

// Decide takes an open proposal out of waiting, once: to applying when by
// confirmed it (the caller makes the change, then Finish), or to rejected.
// check sees it first, under the lock, and may refuse. Whatever worker,
// whatever host: only one decision is ever taken. With Redis, the
// decision is claimed under the lock once check passed: a claim taken
// and then not written (the store failed) leaves the proposal to run
// out, never decided twice.
func (s *MCP) Decide(id, by string, confirm bool, note string, check func(MCPProposal) error) (MCPProposal, error) {
	now := s.now()
	p, ok := s.Proposal(id)
	if !ok || !p.Open(now) {
		return MCPProposal{}, ErrProposalGone
	}
	if check != nil {
		if err := check(p); err != nil {
			return MCPProposal{}, err
		}
	}
	var took MCPProposal
	values := map[string]MCPProposal{}
	err := s.proposals.change(func(m map[string]MCPProposal) ([]string, []string, error) {
		e, there := m[id]
		if !there || !e.Open(now) {
			return nil, nil, ErrProposalGone
		}
		if check != nil {
			if err := check(e); err != nil {
				return nil, nil, err
			}
		}
		if s.Claim != nil {
			first, err := s.Claim(mcpProposalPrefix+id, e.Expires.Add(mcpProposalKept+time.Hour))
			if err != nil {
				return nil, nil, err
			}
			if !first {
				return nil, nil, ErrProposalGone
			}
		}
		e.State, e.Decided, e.DecidedBy, e.Note = ProposalRejected, now, by, note
		if confirm {
			e.State = ProposalApplying
		}
		m[id], values[id], took = e, e, e
		return []string{id}, nil, nil
	}, values)
	if err != nil && took.ID != "" {
		// Written, but the store failed after: the decision stands if
		// the proposal now says so.
		_ = s.proposals.Reload()
		if e, ok := s.proposals.Snapshot()[id]; ok && e.State == took.State && e.DecidedBy == by && e.Decided.Equal(now) {
			return e, nil
		}
	}
	if err != nil {
		return MCPProposal{}, err
	}
	return took, nil
}

// Finish records how a confirmed proposal went: made, or failed and why.
func (s *MCP) Finish(id string, made bool, note string) (MCPProposal, error) {
	var took MCPProposal
	values := map[string]MCPProposal{}
	err := s.proposals.change(func(m map[string]MCPProposal) ([]string, []string, error) {
		e, there := m[id]
		if !there || e.State != ProposalApplying {
			return nil, nil, ErrProposalGone
		}
		e.State, e.Note = ProposalConfirmed, note
		if !made {
			e.State = ProposalFailed
		}
		m[id], values[id], took = e, e, e
		return []string{id}, nil, nil
	}, values)
	return took, err
}
