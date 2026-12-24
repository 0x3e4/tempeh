package state

import (
	"slices"
	"strings"
	"time"
)

// What happens to the bots of a category, besides what the rules decide.
const (
	BotAllow     = "allow"     // verified bots are allowed; the rules judge the others
	BotVerified  = "verified"  // verified bots are allowed, the others blocked
	BotChallenge = "challenge" // every bot of the category is challenged
	BotBlock     = "block"     // every bot of the category is blocked
)

// BotActions are the actions a category can have.
var BotActions = []string{BotAllow, BotVerified, BotChallenge, BotBlock}

// BotRule says what happens to the declared bots of a category, set on the
// dashboard or through the admin API.
type BotRule struct {
	Category string    `json:"category"`
	Action   string    `json:"action"`
	By       string    `json:"by,omitempty"`
	Added    time.Time `json:"added,omitzero"` // not of one set in tempeh.yaml
}

// maxBotRules bounds the store: there are only so many categories.
const maxBotRules = 32

// Bots holds the bot rules. Snapshot is read on every request.
type Bots struct {
	r *Records[BotRule]
}

// NewBots loads the rules from file if it exists. An empty file name keeps
// them in memory.
func NewBots(file string) (*Bots, error) {
	r, err := newRecords(file, maxBotRules, func(cat string, e BotRule) bool {
		return e.Category == cat && slices.Contains(BotActions, e.Action)
	}, nil)
	if err != nil {
		return nil, err
	}
	return &Bots{r: r}, nil
}

// Snapshot is the rules by category; it must not be changed. A nil Bots
// has none.
func (b *Bots) Snapshot() map[string]BotRule {
	if b == nil {
		return nil
	}
	return b.r.Snapshot()
}

// List returns the rules, sorted by category.
func (b *Bots) List() []BotRule {
	out := make([]BotRule, 0)
	for _, e := range b.Snapshot() {
		out = append(out, e)
	}
	slices.SortFunc(out, func(x, y BotRule) int { return strings.Compare(x.Category, y.Category) })
	return out
}

// Set gives a category its rule, replacing the one it had.
func (b *Bots) Set(e BotRule) error {
	return b.r.Put(map[string]BotRule{e.Category: e}, false)
}

// Remove leaves a category to the rules again. It reports whether it had
// a rule.
func (b *Bots) Remove(category string) (bool, error) { return b.r.Delete(category) }

// Refresh picks up what other workers changed.
func (b *Bots) Refresh() error { return b.r.Refresh() }

// Share moves the rules to st, for workers on different hosts.
func (b *Bots) Share(st Store) error { return b.r.Share(st) }

// Pend refuses changes until Share; see Records.Pend.
func (b *Bots) Pend() { b.r.Pend() }

// Gen grows with every change, here or from another worker: the
// dashboard's live stream watches it. A nil Bots has none.
func (x *Bots) Gen() uint64 {
	if x == nil {
		return 0
	}
	return x.r.Gen()
}
