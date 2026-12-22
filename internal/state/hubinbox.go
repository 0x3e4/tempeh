package state

import (
	"cmp"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"crypto/rand"
)

// HubProposal is a rule a node sent to this tempeh (rule_hub.inbox). It
// waits until a person takes or rejects it. Title, YAML and Note are the
// node's own text, never trusted.
type HubProposal struct {
	ID    string `json:"id"`   // 16 hex digits
	Node  string `json:"node"` // the node's id
	Name  string `json:"name"` // and its name, then
	Rule  string `json:"rule"` // the rule's id
	Title string `json:"title,omitempty"`
	YAML  string `json:"yaml,omitempty"` // only while it waits
	Hash  string `json:"hash"`           // of YAML: what someone looked at
	Note  string `json:"note,omitempty"`

	State   string    `json:"state"`
	At      time.Time `json:"at"`
	Decided time.Time `json:"decided,omitzero"`
	By      string    `json:"by,omitempty"`  // who decided
	Why     string    `json:"why,omitempty"` // what they said, for the node
}

// The states of a HubProposal.
const (
	HubWaiting  = "waiting"
	HubTaken    = "taken"
	HubRejected = "rejected"
)

const (
	maxHubWaiting = 10  // a node
	maxHubInbox   = 200 // waiting, all nodes
	maxHubKept    = 2 * maxHubInbox
	hubKept       = 30 * 24 * time.Hour // decided, for the node to ask about
	maxHubRule    = 16 << 10
)

var (
	// ErrHubNodeFull and ErrHubInboxFull: so many wait already.
	ErrHubNodeFull  = errors.New("10 of this node's rules wait already: someone has to decide on them first")
	ErrHubInboxFull = errors.New("too many rules wait here: someone has to decide on them first")
	// ErrHubProposalGone: it was decided, or a newer version came.
	ErrHubProposalGone = errors.New("no such rule waits: it was decided, or its node sent a newer version")
	// ErrHubProposalOther: not the version someone looked at.
	ErrHubProposalOther = errors.New("another version of this rule came since: look at it again")
)

// HubInbox are the rules the nodes sent.
type HubInbox struct {
	r *Records[HubProposal]
	// Claim, with workers on several hosts (Redis), records name until
	// then and reports whether it was the first: changes to the table are
	// not atomic across hosts.
	Claim func(name string, until time.Time) (bool, error)
}

// NewHubInbox loads them from file, if it exists; an empty name keeps them
// in memory.
func NewHubInbox(file string) (*HubInbox, error) {
	r, err := newRecords(file, maxHubInbox+maxHubKept, validHubProposal, nil)
	if err != nil {
		return nil, err
	}
	r.fresh = true
	return &HubInbox{r: r}, nil
}

func validHubProposal(id string, p HubProposal) bool {
	if p.ID != id || len(id) != 16 || !hubNodeID.MatchString(p.Node) || p.Rule == "" || p.Hash == "" || p.At.IsZero() || len(p.YAML) > maxHubRule {
		return false
	}
	switch p.State {
	case HubWaiting:
		return p.YAML != ""
	case HubTaken, HubRejected:
		return !p.Decided.IsZero()
	}
	return false
}

// Put keeps a rule sent, in place of what the node sent under its id
// before. The same one again while it waits is that one; news says whether
// a rule waits that did not before.
func (h *HubInbox) Put(p HubProposal, now time.Time) (out HubProposal, news bool, err error) {
	p.State, p.Decided = HubWaiting, time.Time{}
	return h.put(p, now)
}

// PutTaken is Put for a rule that runs here already: nobody has to decide,
// and what the node sent under its id before is out.
func (h *HubInbox) PutTaken(p HubProposal, now time.Time) (out HubProposal, news bool, err error) {
	p.State, p.Decided, p.YAML = HubTaken, now.UTC(), ""
	return h.put(p, now)
}

func hubProposalID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (h *HubInbox) put(p HubProposal, now time.Time) (out HubProposal, news bool, err error) {
	p.ID, p.At, p.By, p.Why = hubProposalID(), now.UTC(), "", ""
	if !validHubProposal(p.ID, p) {
		return p, false, errors.New("not a rule a node could send")
	}
	values := map[string]HubProposal{p.ID: p}
	err = h.r.change(func(m map[string]HubProposal) (put, del []string, err error) {
		out, news = p, true
		waiting, node := 0, 0
		var decided []HubProposal
		for id, e := range m {
			switch {
			case e.Node == p.Node && e.Rule == p.Rule:
				if e.State == HubWaiting {
					news = false
				}
				if e.State == p.State && e.Hash == p.Hash && (e.Note == p.Note || p.State == HubTaken) {
					out, news = e, false
					return nil, nil, nil
				}
				del = append(del, id)
			case e.State == HubWaiting:
				waiting++
				if e.Node == p.Node {
					node++
				}
			case now.Sub(e.Decided) > hubKept:
				del = append(del, id)
			default:
				decided = append(decided, e)
			}
		}
		if p.State == HubWaiting && node >= maxHubWaiting {
			return nil, nil, ErrHubNodeFull
		}
		if p.State == HubWaiting && waiting >= maxHubInbox {
			return nil, nil, ErrHubInboxFull
		}
		if n := len(decided) - maxHubKept + 1; n > 0 {
			slices.SortFunc(decided, func(a, b HubProposal) int { return a.Decided.Compare(b.Decided) })
			for _, e := range decided[:n] {
				del = append(del, e.ID)
			}
		}
		for _, id := range del {
			delete(m, id)
		}
		m[p.ID] = p
		return []string{p.ID}, del, nil
	}, values)
	return out, news && err == nil, err
}

// Get is a rule that waits.
func (h *HubInbox) Get(id string) (HubProposal, bool) {
	if h == nil {
		return HubProposal{}, false
	}
	p, ok := h.r.Snapshot()[id]
	return p, ok && p.State == HubWaiting
}

// Decide takes a rule out of waiting, once, whoever is first. hash is that
// of the version someone looked at.
func (h *HubInbox) Decide(id, hash, by, why string, take bool, now time.Time) (was HubProposal, err error) {
	values := map[string]HubProposal{}
	err = h.r.change(func(m map[string]HubProposal) ([]string, []string, error) {
		p, ok := m[id]
		if !ok || p.State != HubWaiting {
			return nil, nil, ErrHubProposalGone
		}
		if p.Hash != hash {
			return nil, nil, ErrHubProposalOther
		}
		if h.Claim != nil {
			// Not for long: when the store fails after it, someone has to be
			// able to decide later.
			first, err := h.Claim("rule-hub-inbox:"+id, now.Add(5*time.Minute))
			if err != nil {
				return nil, nil, err
			}
			if !first {
				return nil, nil, ErrHubProposalGone
			}
		}
		was = p
		p.State, p.YAML, p.Decided, p.By, p.Why = HubRejected, "", now.UTC(), by, why
		if take {
			p.State = HubTaken
		}
		m[id], values[id] = p, p
		return []string{id}, nil, nil
	}, values)
	return was, err
}

// Reopen puts a rule back that was taken and could not be stored, unless
// its node sent another version, or was removed, meanwhile. Its id is
// another then: the old one is decided on, wherever someone still sees it.
func (h *HubInbox) Reopen(p HubProposal) error {
	was := p.ID
	p.ID = hubProposalID()
	return h.r.change(func(m map[string]HubProposal) ([]string, []string, error) {
		if e, ok := m[was]; !ok || e.State != HubTaken {
			return nil, nil, nil
		}
		delete(m, was)
		m[p.ID] = p
		return []string{p.ID}, []string{was}, nil
	}, map[string]HubProposal{p.ID: p})
}

// Waiting are the rules that wait, the oldest first.
func (h *HubInbox) Waiting() []HubProposal {
	out := []HubProposal{}
	if h != nil {
		for _, p := range h.r.Snapshot() {
			if p.State == HubWaiting {
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, func(a, b HubProposal) int { return cmp.Or(a.At.Compare(b.At), strings.Compare(a.ID, b.ID)) })
	return out
}

// Of are the rules node sent, decided or not.
func (h *HubInbox) Of(node string) []HubProposal {
	var out []HubProposal
	if h != nil {
		for _, p := range h.r.Snapshot() {
			if p.Node == node {
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, func(a, b HubProposal) int { return strings.Compare(a.Rule, b.Rule) })
	return out
}

// Forget removes what a node sent that is one no more.
func (h *HubInbox) Forget(node string) error {
	if h == nil || len(h.Of(node)) == 0 {
		return nil
	}
	return h.r.change(func(m map[string]HubProposal) (_, del []string, _ error) {
		for id, p := range m {
			if p.Node == node {
				del = append(del, id)
				delete(m, id)
			}
		}
		return nil, del, nil
	}, nil)
}

// Refresh picks up what other workers changed.
func (h *HubInbox) Refresh() error { return h.r.Refresh() }

// Share moves them to st, for workers on different hosts.
func (h *HubInbox) Share(st Store) error { return h.r.Share(st) }

// Pend refuses changes until Share; see Records.Pend.
func (h *HubInbox) Pend() { h.r.Pend() }

// Gen grows with every change.
func (h *HubInbox) Gen() uint64 {
	if h == nil {
		return 0
	}
	return h.r.Gen()
}
