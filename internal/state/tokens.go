package state

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// TokenEntry is an API token with a role, made on the dashboard or through
// the admin API. Only a hash of the token is kept: it is shown once, when
// it is made.
type TokenEntry struct {
	ID      string    `json:"id"`   // 8 hex digits, also at the start of the token
	Name    string    `json:"name"` // what it is for: "enforcer", "grafana"
	Role    string    `json:"role"` // viewer, operator or admin
	Hash    string    `json:"hash"` // SHA-256 of the token, hex
	By      string    `json:"by,omitempty"`
	Added   time.Time `json:"added"`
	Expires time.Time `json:"expires,omitzero"` // zero: never
}

// Expired reports whether the token no longer works.
func (e TokenEntry) Expired(now time.Time) bool { return !e.Expires.IsZero() && now.After(e.Expires) }

const (
	maxTokens   = 200
	tokenPrefix = "tempeh_"
)

// Tokens holds the API tokens made at runtime, shared by all workers.
type Tokens struct {
	r *Records[TokenEntry]
}

// NewTokens loads the tokens from file if it exists. An empty file name
// keeps them in memory.
func NewTokens(file string) (*Tokens, error) {
	r, err := newRecords(file, maxTokens, func(id string, e TokenEntry) bool {
		return e.ID == id && ValidToken(e)
	}, nil)
	if err != nil {
		return nil, err
	}
	return &Tokens{r: r}, nil
}

// NewToken makes a token: tempeh_<id>_<secret>. The id finds its entry,
// the secret is 32 random bytes.
func NewToken() (token, id, hash string) {
	b := make([]byte, 4+32)
	_, _ = rand.Read(b)
	id = hex.EncodeToString(b[:4])
	token = tokenPrefix + id + "_" + base64.RawURLEncoding.EncodeToString(b[4:])
	return token, id, TokenHash(token)
}

// TokenHash is what is kept of a token.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Match returns the entry of a token that is one of these and has not
// expired. A nil Tokens has none.
func (t *Tokens) Match(token string, now time.Time) (TokenEntry, bool) {
	if t == nil || !strings.HasPrefix(token, tokenPrefix) || len(token) > 100 {
		return TokenEntry{}, false
	}
	id, _, _ := strings.Cut(strings.TrimPrefix(token, tokenPrefix), "_")
	e, ok := t.r.Snapshot()[id]
	if !ok || e.Expired(now) || subtle.ConstantTimeCompare([]byte(TokenHash(token)), []byte(e.Hash)) != 1 {
		return TokenEntry{}, false
	}
	return e, true
}

// List returns the entries, newest first.
func (t *Tokens) List() []TokenEntry {
	out := make([]TokenEntry, 0)
	for _, e := range t.r.Snapshot() {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b TokenEntry) int { return b.Added.Compare(a.Added) })
	return out
}

// Add keeps a token.
func (t *Tokens) Add(e TokenEntry) error { return t.r.Put(map[string]TokenEntry{e.ID: e}, false) }

// Remove takes a token back. It reports whether it was there.
func (t *Tokens) Remove(id string) (bool, error) { return t.r.Delete(id) }

// Refresh picks up what other workers changed.
func (t *Tokens) Refresh() error { return t.r.Refresh() }

// Share moves the tokens to st, for workers on different hosts.
func (t *Tokens) Share(st Store) error { return t.r.Share(st) }

// Pend refuses changes until Share; see Records.Pend.
func (t *Tokens) Pend() { t.r.Pend() }

// Gen grows with every change, here or from another worker: the
// dashboard's live stream watches it. A nil Tokens has none.
func (x *Tokens) Gen() uint64 {
	if x == nil {
		return 0
	}
	return x.r.Gen()
}

// ValidToken reports whether an entry is one a token can be: an id, the
// hash of its token, a role.
func ValidToken(e TokenEntry) bool {
	return e.ID != "" && len(e.Hash) == 64 && (e.Role == "viewer" || e.Role == "operator" || e.Role == "admin")
}

// AddMany keeps the tokens, over those of the same ids, all or none.
func (t *Tokens) AddMany(es []TokenEntry) error {
	m := make(map[string]TokenEntry, len(es))
	for _, e := range es {
		m[e.ID] = e
	}
	return t.r.Put(m, false)
}

// Fits says whether tokens with these ids could be added now (AddMany).
func (t *Tokens) Fits(ids []string) error { return t.r.Fits(ids) }
