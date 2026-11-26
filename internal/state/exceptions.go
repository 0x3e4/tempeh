package state

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// RuleException is an exception of a rule made on the dashboard or through
// the admin API, where tempeh.yaml is not written: CEL that takes the
// rule's matches where it holds (rule_exceptions).
type RuleException struct {
	Rule  string    `json:"rule"`
	When  string    `json:"when"`
	Note  string    `json:"note,omitempty"`
	By    string    `json:"by,omitempty"`
	Added time.Time `json:"added"`
}

// Bounds of what the store holds, as tempeh.yaml's are checked.
const (
	maxExceptions    = 1000
	MaxExceptionWhen = 2000
	MaxExceptionNote = 200
)

// ExceptionKey is the key of a rule's exception: one per condition.
func ExceptionKey(rule, when string) string {
	sum := sha256.Sum256([]byte(rule + "\x00" + strings.TrimSpace(when)))
	return hex.EncodeToString(sum[:8])
}

// Exceptions holds the exceptions made at runtime: in a file next to the
// bans, or in a Store across hosts. A change needs the rules rebuilt
// (Gen tells).
type Exceptions struct {
	r *Records[RuleException]
}

// NewExceptions loads the exceptions from file if it exists. An empty file
// name keeps them in memory.
func NewExceptions(file string) (*Exceptions, error) {
	r, err := newRecords(file, maxExceptions, func(k string, e RuleException) bool {
		return e.Rule != "" && strings.TrimSpace(e.When) != "" && len(e.When) <= MaxExceptionWhen &&
			len(e.Note) <= MaxExceptionNote && k == ExceptionKey(e.Rule, e.When)
	}, nil)
	if err != nil {
		return nil, err
	}
	return &Exceptions{r: r}, nil
}

// List returns the exceptions, by rule and then by when they were added.
// A nil Exceptions has none.
func (x *Exceptions) List() []RuleException {
	if x == nil {
		return nil
	}
	out := make([]RuleException, 0)
	for _, e := range x.r.Snapshot() {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b RuleException) int {
		if c := strings.Compare(a.Rule, b.Rule); c != 0 {
			return c
		}
		return a.Added.Compare(b.Added)
	})
	return out
}

// Add keeps e; one with the same rule and condition is replaced.
func (x *Exceptions) Add(e RuleException) error {
	e.When = strings.TrimSpace(e.When)
	return x.r.Put(map[string]RuleException{ExceptionKey(e.Rule, e.When): e}, false)
}

// Remove takes the exception of rule with this condition out, and reports
// whether there was one.
func (x *Exceptions) Remove(rule, when string) (bool, error) {
	return x.r.Delete(ExceptionKey(rule, when))
}

// Refresh picks up what other workers changed.
func (x *Exceptions) Refresh() error { return x.r.Refresh() }

// Share moves the exceptions to st, for workers on different hosts.
func (x *Exceptions) Share(st Store) error { return x.r.Share(st) }

// Pend refuses changes until Share; see Records.Pend.
func (x *Exceptions) Pend() { x.r.Pend() }

// Gen grows with every change, here or from another worker. A nil
// Exceptions has none.
func (x *Exceptions) Gen() uint64 {
	if x == nil {
		return 0
	}
	return x.r.Gen()
}
