package state

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// The MCP server's OAuth state: the grants people gave MCP clients, the
// authorization codes on their way to becoming one, the authorization
// requests waiting for a sign-in, and the clients that registered. All are
// shared by the workers like the API tokens: a code made on the worker that
// showed the consent page is redeemed on whichever worker the client's
// token request reaches. Only hashes of tokens and codes are kept. Every
// change reads the file or the store first, so a worker never writes back a
// grant another one ended.

// MCPGrant is what someone allowed one MCP client: its scope, until
// Expires at the latest, and the tokens it holds now.
type MCPGrant struct {
	ID           string    `json:"id"`                      // 16 hex digits, also inside its tokens
	User         string    `json:"user"`                    // as the dashboard names them
	Owner        string    `json:"owner,omitempty"`         // who it is, stably: the provider's subject, or the login proxy's user
	Names        []string  `json:"names,omitempty"`         // what roles may name them by, as at the sign-in
	Typed        bool      `json:"typed,omitempty"`         // Names with their kind (user:, group: ...); bare in a grant from before kinds
	Auth         string    `json:"auth"`                    // "oidc" or "proxy": how roles are read
	ClientID     string    `json:"client_id"`               //
	ClientName   string    `json:"client_name"`             //
	RedirectHost string    `json:"redirect_host,omitempty"` // where the consent sent the code
	ConsentAddr  string    `json:"consent_addr,omitempty"`  // where the person allowed it from: never banned through it
	Scope        string    `json:"scope"`
	Resource     string    `json:"resource"`
	Created      time.Time `json:"created"`
	Expires      time.Time `json:"expires"` // absolute: the person signs in again after
	Idle         int64     `json:"idle"`    // seconds without a refresh that end it; 0: none

	Access    string    `json:"access"` // hash of the current access token
	AccessExp time.Time `json:"access_exp"`
	Prev      string    `json:"prev,omitempty"` // the access token before it, valid until its own end
	PrevExp   time.Time `json:"prev_exp,omitzero"`
	Refresh   string    `json:"refresh"`         // hash of the current refresh token
	Chain     []string  `json:"chain,omitempty"` // the refresh tokens it replaced, newest last: shown again, they end the grant
	Refreshed time.Time `json:"refreshed"`       // when the tokens were made or last renewed

	// A refresh token shown again within moments of its rotation (two
	// requests of the same client at once) gets the same new tokens:
	// they are kept for that short while, encrypted with a key only the
	// old refresh token gives.
	GraceFor string    `json:"grace_for,omitempty"` // hash of the refresh token it answers
	Grace    string    `json:"grace,omitempty"`
	GraceExp time.Time `json:"grace_exp,omitzero"`
}

// Ended reports whether the grant no longer works at now: past its end,
// or unused for longer than Idle.
func (g MCPGrant) Ended(now time.Time) bool {
	return !now.Before(g.Expires) || g.Idle > 0 && now.Sub(g.Refreshed) > time.Duration(g.Idle)*time.Second
}

// owner is whose grant it is, for the bound on grants a person has.
func (g MCPGrant) owner() string {
	if g.Owner != "" {
		return g.Owner
	}
	return strings.ToLower(g.User)
}

// MCPCode is an authorization code: what the consent allowed, until the
// client trades it for tokens, once. A code shown a second time ends the
// grant the first made (RFC 9700 4.2.1).
type MCPCode struct {
	Grant     MCPGrant  `json:"grant"` // without id and tokens
	Redirect  string    `json:"redirect"`
	Challenge string    `json:"challenge"` // PKCE S256
	Expires   time.Time `json:"expires"`
	Used      string    `json:"used,omitempty"` // the grant it became
}

// MCPRequest is an authorization request waiting for its sign-in: the
// query it came with, under an id the sign-in carries along.
type MCPRequest struct {
	Query   string    `json:"query"`
	Addr    string    `json:"addr"` // whom it came from, to bound the waiting requests a sender has
	Expires time.Time `json:"expires"`
}

const (
	maxMCPGrants       = 1000
	maxMCPGrantsUser   = 20
	maxMCPCodes        = 500
	maxMCPCodesUser    = 20
	maxMCPRequests     = 500
	maxMCPRequestsAddr = 5
	mcpChain           = 10               // refresh tokens remembered per grant
	mcpGrace           = 30 * time.Second // a refresh token repeated within this gets the same tokens
	// MCPRequestTTL is how long a request may wait for its sign-in.
	MCPRequestTTL = 10 * time.Minute
	// MaxMCPGrantTTL bounds a grant however it was configured.
	MaxMCPGrantTTL = 90 * 24 * time.Hour

	mcpAccessPrefix  = "tmcp_"
	mcpRefreshPrefix = "tmcpr_"
)

var (
	// ErrMCPTooMany: too many codes, waiting requests or clients.
	ErrMCPTooMany = errors.New("too many MCP sign-ins under way: try again in a few minutes")
	// ErrMCPCode: no such code, or it ran out.
	ErrMCPCode = errors.New("unknown or expired code")
	// ErrMCPCodeUsed: the code was used before; the grant it made ended.
	ErrMCPCodeUsed = errors.New("code used before")
	// ErrMCPRefresh: no such refresh token, or its grant ended.
	ErrMCPRefresh = errors.New("unknown or expired refresh token")
	// ErrMCPRefreshReused: a refresh token that was replaced came back:
	// someone else holds a copy, and the grant ended.
	ErrMCPRefreshReused = errors.New("refresh token used before")
)

// MCP holds the grants, codes, waiting requests and registered clients, in
// files next to the bans or in Stores across hosts.
type MCP struct {
	grants   *Records[MCPGrant]
	codes    *Records[MCPCode]
	requests *Records[MCPRequest]
	clients  *Records[MCPClient]
	// proposals are the changes clients proposed, waiting for a person
	// or decided (mcpproposals.go).
	proposals *Records[MCPProposal]
	now       func() time.Time
	missed    atomic.Int64 // when a lookup that missed last refreshed (UnixNano)
	checked   atomic.Int64 // when Access last looked at the file or the store (UnixNano)

	// Claim, with workers on several hosts (Redis), records name until
	// then unless a worker did already, and reports whether this one was
	// first. Changes to a Store are not atomic across hosts; a code and a
	// refresh token are claimed before they are used, so two workers never
	// both take the same one. Nil on one host, where the file's lock does.
	Claim func(name string, until time.Time) (bool, error)
}

// NewMCP loads the tables from the files file names (mcp-grants.json and
// the like) if they exist. A nil file, or one that gives "", keeps them in
// memory.
func NewMCP(file func(name string) string) (*MCP, error) {
	if file == nil {
		file = func(string) string { return "" }
	}
	g, err := newRecords(file("mcp-grants.json"), maxMCPGrants, func(id string, e MCPGrant) bool {
		return e.ID == id && len(id) == 16 && len(e.Access) == 64 && len(e.Refresh) == 64 && !e.Expires.IsZero()
	}, nil)
	if err != nil {
		return nil, err
	}
	c, err := newRecords(file("mcp-codes.json"), maxMCPCodes, func(hash string, e MCPCode) bool {
		return len(hash) == 64 && !e.Expires.IsZero() && e.Challenge != ""
	}, nil)
	if err != nil {
		return nil, err
	}
	q, err := newRecords(file("mcp-requests.json"), maxMCPRequests, func(id string, e MCPRequest) bool {
		return len(id) == 32 && !e.Expires.IsZero()
	}, nil)
	if err != nil {
		return nil, err
	}
	cl, err := newRecords(file("mcp-clients.json"), maxMCPClients, func(id string, e MCPClient) bool {
		return e.ID == id && strings.HasPrefix(id, mcpClientPrefix) && len(e.Redirects) > 0
	}, nil)
	if err != nil {
		return nil, err
	}
	pr, err := newRecords(file("mcp-proposals.json"), maxMCPProposals, validProposal, nil)
	if err != nil {
		return nil, err
	}
	g.perm, c.perm, q.perm, cl.perm, pr.perm = 0o600, 0o600, 0o600, 0o600, 0o600
	g.fresh, c.fresh, q.fresh, cl.fresh, pr.fresh = true, true, true, true, true
	return &MCP{grants: g, codes: c, requests: q, clients: cl, proposals: pr, now: time.Now}, nil
}

// MCPSecret is a new random token or code with prefix: 32 random bytes,
// after the grant's id when there is one.
func MCPSecret(prefix, id string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	s := base64.RawURLEncoding.EncodeToString(b)
	if id != "" {
		return prefix + id + "_" + s
	}
	return prefix + s
}

func newGrantID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// grantOf is the grant id inside a token, or "".
func grantOf(prefix, token string) string {
	if len(token) > 120 || !strings.HasPrefix(token, prefix) {
		return ""
	}
	id, _, ok := strings.Cut(strings.TrimPrefix(token, prefix), "_")
	if !ok || len(id) != 16 {
		return ""
	}
	if _, err := hex.DecodeString(id); err != nil {
		return ""
	}
	return id
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// refreshDue reports whether a lookup that missed may refresh from the
// file or the store: once a second at most, however many miss.
func (s *MCP) refreshDue(now time.Time) bool {
	last := s.missed.Load()
	return now.UnixNano()-last >= int64(time.Second) && s.missed.CompareAndSwap(last, now.UnixNano())
}

// lookup finds a grant, refreshing once if another worker may have made it
// a moment ago.
func (s *MCP) lookup(id string) (MCPGrant, bool) {
	if g, ok := s.grants.Snapshot()[id]; ok {
		return g, true
	}
	if !s.refreshDue(s.now()) {
		return MCPGrant{}, false
	}
	_ = s.grants.Reload()
	g, ok := s.grants.Snapshot()[id]
	return g, ok
}

// Access returns the grant an access token belongs to, if the token is its
// current or previous one and has not run out, and the grant has not.
func (s *MCP) Access(token string) (MCPGrant, bool) {
	id := grantOf(mcpAccessPrefix, token)
	if s == nil || id == "" {
		return MCPGrant{}, false
	}
	// Whatever this worker holds, the file or the store say now: a grant
	// ended on another worker stops here within a fifth of a second. A
	// stat, or one round trip to Redis, five times a second at most
	// however many calls (or made-up tokens) come.
	if t, last := s.now().UnixNano(), s.checked.Load(); t-last >= int64(200*time.Millisecond) && s.checked.CompareAndSwap(last, t) {
		_ = s.grants.Refresh()
	}
	now := s.now()
	h := TokenHash(token)
	valid := func(g MCPGrant) bool {
		return !g.Ended(now) && (same(h, g.Access) && now.Before(g.AccessExp) || g.Prev != "" && same(h, g.Prev) && now.Before(g.PrevExp))
	}
	g, ok := s.lookup(id)
	if ok && !valid(g) && s.refreshDue(now) {
		// Renewed on another worker a moment ago: look again, once a
		// second at most.
		_ = s.grants.Reload()
		g, ok = s.grants.Snapshot()[id]
	}
	if !ok || !valid(g) {
		return MCPGrant{}, false
	}
	return g, true
}

// AddRequest keeps an authorization request until its sign-in, and returns
// its id. addr bounds what one sender may keep waiting.
func (s *MCP) AddRequest(query, addr string) (string, error) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	now := s.now()
	e := MCPRequest{Query: query, Addr: addr, Expires: now.Add(MCPRequestTTL)}
	values := map[string]MCPRequest{id: e}
	return id, s.requests.change(func(m map[string]MCPRequest) ([]string, []string, error) {
		del := dropEnded(m, func(e MCPRequest) bool { return !now.Before(e.Expires) })
		n := 0
		for _, old := range m {
			if old.Addr == addr {
				n++
			}
		}
		if len(m) >= s.requests.max || n >= maxMCPRequestsAddr {
			return nil, del, ErrMCPTooMany
		}
		m[id] = e
		return []string{id}, del, nil
	}, values)
}

// Request returns the query of a waiting request, if it has not run out.
// It stays: a sign-in that failed may be tried again.
func (s *MCP) Request(id string) (string, bool) {
	if s == nil || len(id) != 32 {
		return "", false
	}
	e, ok := s.requests.Snapshot()[id]
	if !ok {
		_ = s.requests.Reload()
		e, ok = s.requests.Snapshot()[id]
	}
	if !ok || !s.now().Before(e.Expires) {
		return "", false
	}
	return e.Query, true
}

func dropEnded[T any](m map[string]T, ended func(T) bool) []string {
	var del []string
	for k, v := range m {
		if ended(v) {
			delete(m, k)
			del = append(del, k)
		}
	}
	return del
}

// AddCode keeps a code under its hash, and drops the codes that ran out.
func (s *MCP) AddCode(hash string, c MCPCode) error {
	now := s.now()
	values := map[string]MCPCode{hash: c}
	return s.codes.change(func(m map[string]MCPCode) ([]string, []string, error) {
		del := dropEnded(m, func(e MCPCode) bool { return !now.Before(e.Expires) })
		mine := 0
		for _, old := range m {
			if old.Used == "" && old.Grant.owner() == c.Grant.owner() { // used ones stay for their minute, to catch a repeat
				mine++
			}
		}
		if len(m) >= s.codes.max || mine >= maxMCPCodesUser {
			return nil, del, ErrMCPTooMany
		}
		m[hash] = c
		return []string{hash}, del, nil
	}, values)
}

// MCPTokens are what a client gets: the access and refresh tokens, and the
// grant they belong to.
type MCPTokens struct {
	Grant   MCPGrant `json:"-"`
	Access  string   `json:"access"`
	Refresh string   `json:"refresh"`
}

// Redeem trades a code for a grant and its first tokens, once. check sees
// the code first and says whether the request matches it (redirect, PKCE,
// the person's role now); a code is good for one attempt, so after an
// error from check it is used up. A code shown again after it was used
// ends the grant it became, and Redeem reports ErrMCPCodeUsed. The person's
// oldest grant ends to make room for the 21st.
func (s *MCP) Redeem(hash string, check func(MCPCode) error, accessTTL time.Duration) (MCPTokens, error) {
	now := s.now()
	c, ok := s.codes.Snapshot()[hash]
	if !ok {
		_ = s.codes.Reload()
		if c, ok = s.codes.Snapshot()[hash]; !ok {
			return MCPTokens{}, ErrMCPCode
		}
	}
	if !now.Before(c.Expires) {
		return MCPTokens{}, ErrMCPCode
	}
	if s.Claim != nil {
		first, err := s.Claim("mcp-code:"+hash, c.Expires.Add(time.Minute))
		if err != nil {
			return MCPTokens{}, err
		}
		if !first {
			s.endFromCode(hash)
			return MCPTokens{}, ErrMCPCodeUsed
		}
	}
	id := newGrantID()
	var took MCPCode
	used := ""
	err := s.codes.change(func(m map[string]MCPCode) ([]string, []string, error) {
		e, there := m[hash]
		if !there || !now.Before(e.Expires) {
			return nil, nil, ErrMCPCode
		}
		if e.Used != "" {
			used = e.Used
			return nil, nil, ErrMCPCodeUsed
		}
		e.Used = id
		m[hash], took = e, e
		return []string{hash}, nil, nil
	}, map[string]MCPCode{})
	if errors.Is(err, ErrMCPCodeUsed) {
		_, _ = s.grants.Remove(used)
		return MCPTokens{}, err
	}
	if err != nil {
		return MCPTokens{}, err
	}
	if err := check(took); err != nil {
		return MCPTokens{}, err
	}
	g := took.Grant
	g.ID = id
	g.Created = now
	if g.Expires.IsZero() || g.Expires.After(now.Add(MaxMCPGrantTTL)) {
		g.Expires = now.Add(MaxMCPGrantTTL)
	}
	t := MCPTokens{Access: MCPSecret(mcpAccessPrefix, id), Refresh: MCPSecret(mcpRefreshPrefix, id)}
	g.Access, g.AccessExp = TokenHash(t.Access), minTime(now.Add(accessTTL), g.Expires)
	g.Refresh = TokenHash(t.Refresh)
	g.Refreshed = now
	values := map[string]MCPGrant{id: g}
	err = s.grants.change(func(m map[string]MCPGrant) ([]string, []string, error) {
		del := dropEnded(m, func(e MCPGrant) bool { return e.Ended(now) })
		var mine []MCPGrant
		for _, old := range m {
			if old.owner() == g.owner() {
				mine = append(mine, old)
			}
		}
		if len(mine) >= maxMCPGrantsUser {
			slices.SortFunc(mine, func(a, b MCPGrant) int { return a.Created.Compare(b.Created) })
			for _, old := range mine[:len(mine)-maxMCPGrantsUser+1] {
				delete(m, old.ID)
				del = append(del, old.ID)
			}
		}
		if len(m) >= s.grants.max {
			return nil, del, ErrMCPTooMany
		}
		m[id] = g
		return []string{id}, del, nil
	}, values)
	if err != nil {
		return MCPTokens{}, err
	}
	t.Grant = g
	return t, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// endFromCode ends the grant a code became, when the code is shown again.
func (s *MCP) endFromCode(hash string) {
	_ = s.codes.Reload()
	if c, ok := s.codes.Snapshot()[hash]; ok && c.Used != "" {
		_, _ = s.grants.Remove(c.Used)
	}
}

// graceKey is the key the tokens kept for a repeated refresh are sealed
// with: only the refresh token they answer gives it.
func graceKey(refresh string) []byte {
	k, _ := hkdf.Key(sha256.New, []byte(refresh), nil, "tempeh mcp refresh grace", 32)
	return k
}

func seal(key []byte, t MCPTokens) string {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	plain, _ := json.Marshal(t)
	return base64.RawStdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, nil))
}

func unseal(key []byte, s string) (MCPTokens, bool) {
	var t MCPTokens
	raw, err := base64.RawStdEncoding.DecodeString(s)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	if err != nil || len(raw) < gcm.NonceSize() {
		return t, false
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil || json.Unmarshal(plain, &t) != nil {
		return t, false
	}
	return t, true
}

// again answers a refresh token repeated within the grace: the tokens its
// first use got, if g still keeps them for it.
func again(g MCPGrant, token, h string, now time.Time) (MCPTokens, bool) {
	if g.GraceFor == "" || !same(h, g.GraceFor) || !now.Before(g.GraceExp) {
		return MCPTokens{}, false
	}
	t, ok := unseal(graceKey(token), g.Grace)
	t.Grant = g
	return t, ok
}

// Renew trades a refresh token for new tokens. The old refresh token dies:
// repeated within moments (the same client asking twice at once) it gets
// the same new tokens, later it ends the grant (someone holds a copy) and
// Renew reports ErrMCPRefreshReused. check sees the grant first (the
// client, the person's role now, the scope asked for) and may narrow its
// scope; a repeat within the grace is checked too, without the narrowing.
func (s *MCP) Renew(token string, check func(*MCPGrant) error, accessTTL time.Duration) (MCPTokens, error) {
	id := grantOf(mcpRefreshPrefix, token)
	if s == nil || id == "" {
		return MCPTokens{}, ErrMCPRefresh
	}
	now := s.now()
	h := TokenHash(token)
	inChain := func(g MCPGrant) bool { return slices.ContainsFunc(g.Chain, func(c string) bool { return same(h, c) }) }
	g, ok := s.lookup(id)
	if ok && !same(h, g.Refresh) && !inChain(g) {
		_ = s.grants.Reload() // renewed on another worker a moment ago
		g, ok = s.grants.Snapshot()[id]
	}
	if !ok || g.Ended(now) {
		return MCPTokens{}, ErrMCPRefresh
	}
	grace := func(g MCPGrant) (MCPTokens, bool, error) {
		t, ok := again(g, token, h, now)
		if !ok {
			return t, false, nil
		}
		c := g
		return t, true, check(&c) // the same client, the role, the allowlist: as for a first use
	}
	if inChain(g) {
		if t, ok, err := grace(g); ok {
			return t, err
		}
		_, _ = s.grants.Remove(id)
		return MCPTokens{}, ErrMCPRefreshReused
	}
	if !same(h, g.Refresh) {
		return MCPTokens{}, ErrMCPRefresh
	}
	if s.Claim != nil {
		first, err := s.Claim("mcp-refresh:"+h, g.Expires)
		if err != nil {
			return MCPTokens{}, err
		}
		if !first {
			// Another host took it a moment ago: the same client asking
			// twice gets what that host gave, once it is written.
			for range 20 {
				_ = s.grants.Reload()
				if g, ok := s.grants.Snapshot()[id]; ok {
					if t, ok, err := grace(g); ok {
						return t, err
					}
				}
				time.Sleep(100 * time.Millisecond)
			}
			_, _ = s.grants.Remove(id)
			return MCPTokens{}, ErrMCPRefreshReused
		}
	}
	t := MCPTokens{Access: MCPSecret(mcpAccessPrefix, id), Refresh: MCPSecret(mcpRefreshPrefix, id)}
	var out MCPGrant
	values := map[string]MCPGrant{}
	var repeat *MCPTokens
	reused := false
	err := s.grants.change(func(m map[string]MCPGrant) ([]string, []string, error) {
		e, there := m[id]
		switch {
		case !there || e.Ended(now):
			return nil, nil, ErrMCPRefresh
		case inChain(e):
			if t, ok, err := grace(e); ok { // another worker of this host, a moment ago
				repeat = &t
				return nil, nil, err
			}
			reused = true
			delete(m, id)
			return nil, []string{id}, nil
		case !same(h, e.Refresh):
			return nil, nil, ErrMCPRefresh
		}
		if err := check(&e); err != nil {
			return nil, nil, err
		}
		if e.Access != "" {
			e.Prev, e.PrevExp = e.Access, e.AccessExp
		}
		e.Access, e.AccessExp = TokenHash(t.Access), minTime(now.Add(accessTTL), e.Expires)
		e.Chain = append(e.Chain, e.Refresh)
		if len(e.Chain) > mcpChain {
			e.Chain = e.Chain[len(e.Chain)-mcpChain:]
		}
		e.Refresh = TokenHash(t.Refresh)
		e.GraceFor, e.Grace, e.GraceExp = h, seal(graceKey(token), t), now.Add(mcpGrace)
		e.Refreshed = now
		m[id], values[id], out = e, e, e
		return []string{id}, nil, nil
	}, values)
	switch {
	case reused:
		return MCPTokens{}, ErrMCPRefreshReused
	case err != nil:
		return MCPTokens{}, err
	case repeat != nil:
		return *repeat, nil
	}
	t.Grant = out
	return t, nil
}

// Revoke ends the grant a token (access or refresh) belongs to, if the
// token is one of its own. It reports whether one ended.
func (s *MCP) Revoke(token string) (bool, error) {
	if s == nil {
		return false, nil
	}
	id := grantOf(mcpAccessPrefix, token)
	if id == "" {
		id = grantOf(mcpRefreshPrefix, token)
	}
	if id == "" {
		return false, nil
	}
	g, ok := s.lookup(id)
	if !ok {
		return false, nil
	}
	h := TokenHash(token)
	if !same(h, g.Access) && !same(h, g.Refresh) && !(g.Prev != "" && same(h, g.Prev)) {
		return false, nil
	}
	return s.grants.Remove(id)
}

// End ends a grant by its id (the dashboard, the admin API).
func (s *MCP) End(id string) (bool, error) {
	if s == nil {
		return false, nil
	}
	return s.grants.Remove(id)
}

// Grant returns a grant by its id, if it has not ended.
func (s *MCP) Grant(id string) (MCPGrant, bool) {
	if s == nil {
		return MCPGrant{}, false
	}
	g, ok := s.lookup(id)
	return g, ok && !g.Ended(s.now())
}

// Grants lists the grants that have not ended, newest first.
func (s *MCP) Grants() []MCPGrant {
	if s == nil {
		return nil
	}
	now := s.now()
	out := make([]MCPGrant, 0)
	for _, g := range s.grants.Snapshot() {
		if !g.Ended(now) {
			out = append(out, g)
		}
	}
	slices.SortFunc(out, func(a, b MCPGrant) int { return b.Created.Compare(a.Created) })
	return out
}

// Refresh picks up what other workers changed.
func (s *MCP) Refresh() error {
	return errors.Join(s.grants.Refresh(), s.codes.Refresh(), s.requests.Refresh(), s.clients.Refresh(), s.proposals.Refresh())
}

// Share moves the tables to stores, for workers on different hosts.
func (s *MCP) Share(set func(name string) Store) error {
	if err := s.grants.Share(set("mcp_grants")); err != nil {
		return fmt.Errorf("mcp grants: %w", err)
	}
	if err := s.codes.Share(set("mcp_codes")); err != nil {
		return fmt.Errorf("mcp codes: %w", err)
	}
	if err := s.requests.Share(set("mcp_requests")); err != nil {
		return fmt.Errorf("mcp requests: %w", err)
	}
	if err := s.clients.Share(set("mcp_clients")); err != nil {
		return fmt.Errorf("mcp clients: %w", err)
	}
	if err := s.proposals.Share(set("mcp_proposals")); err != nil {
		return fmt.Errorf("mcp proposals: %w", err)
	}
	return nil
}

// Pend refuses changes until Share; see Records.Pend.
func (s *MCP) Pend() {
	s.grants.Pend()
	s.codes.Pend()
	s.requests.Pend()
	s.clients.Pend()
	s.proposals.Pend()
}

// Gen grows with every change to the grants and the proposals: the
// dashboard's live stream watches it. A nil MCP has none.
func (s *MCP) Gen() uint64 {
	if s == nil {
		return 0
	}
	return s.grants.Gen() + s.proposals.Gen()
}

// MCPClient is a client registered dynamically (RFC 7591), for clients
// that cannot name themselves by a metadata URL.
type MCPClient struct {
	ID        string    `json:"id"` // "dcr_" and 32 hex digits
	Name      string    `json:"name"`
	Redirects []string  `json:"redirects"`
	Created   time.Time `json:"created"`
	Granted   time.Time `json:"granted,omitzero"` // when someone last allowed it
}

const (
	maxMCPClients = 500
	// mcpClientUnused is how long a registration nobody allowed is kept:
	// a flood of them goes before any client someone uses.
	mcpClientUnused = time.Hour
	mcpClientPrefix = "dcr_"
)

func (c MCPClient) ended(now time.Time) bool {
	if c.Granted.IsZero() {
		return now.Sub(c.Created) > mcpClientUnused
	}
	return now.Sub(c.Granted) > MaxMCPGrantTTL
}

// Register keeps a new client and returns it. When the table is full, the
// oldest registration nobody allowed makes room; if every one was allowed,
// Register refuses.
func (s *MCP) Register(name string, redirects []string) (MCPClient, error) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	now := s.now()
	c := MCPClient{ID: mcpClientPrefix + hex.EncodeToString(b), Name: name, Redirects: redirects, Created: now}
	values := map[string]MCPClient{c.ID: c}
	return c, s.clients.change(func(m map[string]MCPClient) ([]string, []string, error) {
		del := dropEnded(m, func(e MCPClient) bool { return e.ended(now) })
		if len(m) >= s.clients.max {
			oldest := ""
			for k, e := range m {
				if e.Granted.IsZero() && (oldest == "" || e.Created.Before(m[oldest].Created)) {
					oldest = k
				}
			}
			if oldest == "" {
				return nil, del, ErrMCPTooMany
			}
			delete(m, oldest)
			del = append(del, oldest)
		}
		m[c.ID] = c
		return []string{c.ID}, del, nil
	}, values)
}

// Client returns a registered client, if it is still kept.
func (s *MCP) Client(id string) (MCPClient, bool) {
	if s == nil || !strings.HasPrefix(id, mcpClientPrefix) || len(id) != len(mcpClientPrefix)+32 {
		return MCPClient{}, false
	}
	c, ok := s.clients.Snapshot()[id]
	if !ok {
		_ = s.clients.Reload()
		c, ok = s.clients.Snapshot()[id]
	}
	return c, ok && !c.ended(s.now())
}

// Allowed notes that someone allowed a registered client: it is kept
// while its grants may last.
func (s *MCP) Allowed(id string) error {
	now := s.now()
	values := map[string]MCPClient{}
	return s.clients.change(func(m map[string]MCPClient) ([]string, []string, error) {
		c, ok := m[id]
		if !ok {
			return nil, nil, nil
		}
		c.Granted = now
		m[id], values[id] = c, c
		return []string{id}, nil, nil
	}, values)
}
