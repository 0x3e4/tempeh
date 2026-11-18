package state

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func mcpCode(user string, now time.Time) MCPCode {
	return MCPCode{
		Grant:     MCPGrant{User: user, Auth: "oidc", ClientID: "https://client.example.com/meta", Scope: "tempeh:read", Resource: "https://mcp.example.com/mcp", Expires: now.Add(24 * time.Hour)},
		Redirect:  "https://client.example.com/cb",
		Challenge: "challenge",
		Expires:   now.Add(time.Minute),
	}
}

func newMCP(t *testing.T) (*MCP, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := NewMCP(func(n string) string { return filepath.Join(dir, n) })
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func ok(MCPCode) error { return nil }

// A code becomes a grant once; shown again, it ends the grant. The access
// token works until it runs out, the refresh token renews once, and the
// old refresh token shown again ends the grant.
func TestMCPGrantLifecycle(t *testing.T) {
	s, _ := newMCP(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	code := MCPSecret("", "")
	h := TokenHash(code)
	if err := s.AddCode(h, mcpCode("ada", now)); err != nil {
		t.Fatal(err)
	}
	tok, err := s.Redeem(h, ok, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if g, found := s.Access(tok.Access); !found || g.User != "ada" || g.Scope != "tempeh:read" {
		t.Fatalf("access: %v %+v", found, g)
	}
	if _, found := s.Access(tok.Refresh); found {
		t.Fatal("a refresh token is no access token")
	}
	if _, err := s.Redeem(h, ok, time.Hour); !errors.Is(err, ErrMCPCodeUsed) {
		t.Fatalf("second redemption: %v", err)
	}
	if _, found := s.Access(tok.Access); found {
		t.Fatal("the grant of a code used twice must end")
	}

	// A fresh grant: renew, then the old refresh token ends it.
	code = MCPSecret("", "")
	h = TokenHash(code)
	_ = s.AddCode(h, mcpCode("ada", now))
	tok, _ = s.Redeem(h, ok, time.Hour)
	next, err := s.Renew(tok.Refresh, func(*MCPGrant) error { return nil }, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := s.Access(next.Access); !found {
		t.Fatal("renewed access token")
	}
	if _, found := s.Access(tok.Access); !found {
		t.Fatal("the previous access token lasts until its own end")
	}
	if again, err := s.Renew(tok.Refresh, func(*MCPGrant) error { return nil }, time.Hour); err != nil || again.Access != next.Access || again.Refresh != next.Refresh {
		t.Fatalf("a refresh repeated at once gets the same tokens: %v", err)
	}
	now = now.Add(31 * time.Second)
	if _, err := s.Renew(tok.Refresh, func(*MCPGrant) error { return nil }, time.Hour); !errors.Is(err, ErrMCPRefreshReused) {
		t.Fatalf("old refresh token: %v", err)
	}
	if _, found := s.Access(next.Access); found {
		t.Fatal("a reused refresh token must end the grant")
	}

	// Access tokens run out; the grant ends at its absolute end.
	code = MCPSecret("", "")
	h = TokenHash(code)
	_ = s.AddCode(h, mcpCode("ada", now))
	tok, _ = s.Redeem(h, ok, time.Hour)
	now = now.Add(61 * time.Minute)
	if _, found := s.Access(tok.Access); found {
		t.Fatal("an access token past its hour")
	}
	if _, err := s.Renew(tok.Refresh, func(*MCPGrant) error { return nil }, time.Hour); err != nil {
		t.Fatalf("renew within the grant: %v", err)
	}
	now = now.Add(24 * time.Hour)
	if _, err := s.Renew(tok.Refresh, func(*MCPGrant) error { return nil }, time.Hour); err == nil {
		t.Fatal("renewed past the grant's end")
	}
}

// Codes run out after their minute, and a failed check uses the code up.
func TestMCPCodeRules(t *testing.T) {
	s, _ := newMCP(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	h := TokenHash(MCPSecret("", ""))
	_ = s.AddCode(h, mcpCode("ada", now))
	now = now.Add(2 * time.Minute)
	if _, err := s.Redeem(h, ok, time.Hour); !errors.Is(err, ErrMCPCode) {
		t.Fatalf("expired code: %v", err)
	}
	now = time.Now()
	h = TokenHash(MCPSecret("", ""))
	_ = s.AddCode(h, mcpCode("ada", now))
	bad := errors.New("wrong verifier")
	if _, err := s.Redeem(h, func(MCPCode) error { return bad }, time.Hour); !errors.Is(err, bad) {
		t.Fatalf("check: %v", err)
	}
	if _, err := s.Redeem(h, ok, time.Hour); !errors.Is(err, ErrMCPCodeUsed) {
		t.Fatalf("a code is good for one try: %v", err)
	}
	for range maxMCPCodesUser {
		if err := s.AddCode(TokenHash(MCPSecret("", "")), mcpCode("bob", now)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddCode(TokenHash(MCPSecret("", "")), mcpCode("bob", now)); !errors.Is(err, ErrMCPTooMany) {
		t.Fatalf("codes per person: %v", err)
	}
}

// Two workers sharing the files: a code made on one is redeemed on the
// other, and only one of two racing redemptions wins.
func TestMCPWorkers(t *testing.T) {
	dir := t.TempDir()
	in := func(n string) string { return filepath.Join(dir, n) }
	a, _ := NewMCP(in)
	b, _ := NewMCP(in)
	now := time.Now()
	h := TokenHash(MCPSecret("", ""))
	if err := a.AddCode(h, mcpCode("ada", now)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	var toks [2]MCPTokens
	for i, s := range []*MCP{a, b} {
		wg.Go(func() { toks[i], errs[i] = s.Redeem(h, ok, time.Hour) })
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		}
	}
	if won > 1 {
		t.Fatalf("both workers redeemed the code: %v", errs)
	}
	// Whatever happened, a token from the winner works on the other worker
	// unless the loser ended it; and revocation on one ends it on both.
	h = TokenHash(MCPSecret("", ""))
	_ = a.AddCode(h, mcpCode("ada", now))
	tok, err := b.Redeem(h, ok, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b.missed.Store(0)
	a.missed.Store(0)
	if _, found := a.Access(tok.Access); !found {
		t.Fatal("a grant made on another worker")
	}
	if ended, err := a.Revoke(tok.Refresh); !ended || err != nil {
		t.Fatalf("revoke: %v %v", ended, err)
	}
	_ = b.Refresh()
	if _, found := b.Access(tok.Access); found {
		t.Fatal("revoked on one worker, still working on the other")
	}
}

// With Redis, a claim decides which worker takes a code or a refresh
// token; a lost claim counts as a reuse.
func TestMCPClaim(t *testing.T) {
	s, _ := newMCP(t)
	claimed := map[string]bool{}
	var mu sync.Mutex
	s.Claim = func(name string, _ time.Time) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if claimed[name] {
			return false, nil
		}
		claimed[name] = true
		return true, nil
	}
	now := time.Now()
	h := TokenHash(MCPSecret("", ""))
	_ = s.AddCode(h, mcpCode("ada", now))
	tok, err := s.Redeem(h, ok, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claimed["mcp-refresh:"+TokenHash(tok.Refresh)] = true // another host took it
	if _, err := s.Renew(tok.Refresh, func(*MCPGrant) error { return nil }, time.Hour); !errors.Is(err, ErrMCPRefreshReused) {
		t.Fatalf("lost claim: %v", err)
	}
	if _, found := s.Access(tok.Access); found {
		t.Fatal("the grant must end")
	}
}

// Tokens that are not ours, or are malformed, find nothing.
func TestMCPForeignTokens(t *testing.T) {
	s, _ := newMCP(t)
	for _, tok := range []string{"", "tmcp_", "tmcp_zzzzzzzzzzzzzzzz_x", "tempeh_0123abcd_x", "tmcp_0123456789abcdef", "Bearer x"} {
		if _, found := s.Access(tok); found {
			t.Fatalf("%q found a grant", tok)
		}
		if _, err := s.Renew(tok, func(*MCPGrant) error { return nil }, time.Hour); err == nil {
			t.Fatalf("%q renewed", tok)
		}
	}
	var none *MCP
	if _, found := none.Access("tmcp_0123456789abcdef_x"); found {
		t.Fatal("nil store")
	}
}

// A grant unused for longer than its idle time ends; the 21st grant of a
// person ends their oldest.
func TestMCPIdleAndOldest(t *testing.T) {
	s, _ := newMCP(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	c := mcpCode("ada", now)
	c.Grant.Idle = int64((2 * time.Hour).Seconds())
	h := TokenHash(MCPSecret("", ""))
	_ = s.AddCode(h, c)
	tok, _ := s.Redeem(h, ok, time.Hour)
	now = now.Add(90 * time.Minute)
	if _, err := s.Renew(tok.Refresh, func(*MCPGrant) error { return nil }, time.Hour); err != nil {
		t.Fatalf("within the idle time: %v", err)
	}
	now = now.Add(3 * time.Hour)
	if _, err := s.Renew(tok.Refresh, func(*MCPGrant) error { return nil }, time.Hour); err == nil {
		t.Fatal("renewed after idling too long")
	}

	var first MCPTokens
	for i := range maxMCPGrantsUser + 1 {
		now = now.Add(time.Second)
		h := TokenHash(MCPSecret("", ""))
		if err := s.AddCode(h, mcpCode("bob", now)); err != nil {
			t.Fatal(err)
		}
		tok, err := s.Redeem(h, ok, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = tok
		}
	}
	if _, found := s.Access(first.Access); found {
		t.Fatal("the oldest grant must make room")
	}
	n := 0
	for _, g := range s.Grants() {
		if g.User == "bob" {
			n++
		}
	}
	if n != maxMCPGrantsUser {
		t.Fatalf("bob has %d grants", n)
	}
}

// Requests wait for their sign-in for ten minutes, at most 20 a sender.
func TestMCPRequests(t *testing.T) {
	s, _ := newMCP(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	id, err := s.AddRequest("response_type=code", "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	if q, found := s.Request(id); !found || q != "response_type=code" {
		t.Fatalf("request: %q %v", q, found)
	}
	for range maxMCPRequestsAddr - 1 {
		if _, err := s.AddRequest("x", "198.51.100.7"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddRequest("x", "198.51.100.7"); !errors.Is(err, ErrMCPTooMany) {
		t.Fatalf("requests per sender: %v", err)
	}
	if _, err := s.AddRequest("x", "198.51.100.8"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(MCPRequestTTL + time.Second)
	if _, found := s.Request(id); found {
		t.Fatal("a request past its ten minutes")
	}
	if _, found := s.Request("../../etc"); found {
		t.Fatal("a malformed id")
	}
}

// With Redis, a worker that has not refreshed yet does not bring back a
// grant another one ended (review finding: a stale copy written back).
func TestMCPStaleStore(t *testing.T) {
	stores := map[string]*memStore{}
	set := func(n string) Store {
		if stores[n] == nil {
			stores[n] = &memStore{m: map[string]string{}}
		}
		return stores[n]
	}
	a, _ := NewMCP(nil)
	b, _ := NewMCP(nil)
	if err := a.Share(set); err != nil {
		t.Fatal(err)
	}
	if err := b.Share(set); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	h := TokenHash(MCPSecret("", ""))
	_ = a.AddCode(h, mcpCode("ada", now))
	tok, err := a.Redeem(h, ok, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Refresh() // b knows the grant
	if ended, _ := a.End(tok.Grant.ID); !ended {
		t.Fatal("end")
	}
	// b has not refreshed: its copy still holds the grant.
	if _, err := b.Renew(tok.Refresh, func(*MCPGrant) error { return nil }, time.Hour); err == nil {
		t.Fatal("a stale worker renewed an ended grant")
	}
	_ = a.Refresh()
	if _, found := a.Access(tok.Access); found {
		t.Fatal("the ended grant came back")
	}
}

// A code shown again on another worker ends the grant the first worker
// made, though the second never loaded it.
func TestMCPCodeReplayElsewhere(t *testing.T) {
	dir := t.TempDir()
	in := func(n string) string { return filepath.Join(dir, n) }
	a, _ := NewMCP(in)
	b, _ := NewMCP(in)
	now := time.Now()
	h := TokenHash(MCPSecret("", ""))
	_ = a.AddCode(h, mcpCode("ada", now))
	tok, err := a.Redeem(h, ok, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Redeem(h, ok, time.Hour); !errors.Is(err, ErrMCPCodeUsed) {
		t.Fatalf("replay: %v", err)
	}
	a.missed.Store(0)
	if _, found := a.Access(tok.Access); found {
		t.Fatal("the grant of a replayed code still works")
	}
}

// A refresh repeated within the grace is checked like the first: another
// client, a lost role, get nothing.
func TestMCPGraceChecked(t *testing.T) {
	s, _ := newMCP(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	h := TokenHash(MCPSecret("", ""))
	_ = s.AddCode(h, mcpCode("ada", now))
	tok, _ := s.Redeem(h, ok, time.Hour)
	if _, err := s.Renew(tok.Refresh, func(*MCPGrant) error { return nil }, time.Hour); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("another client")
	if _, err := s.Renew(tok.Refresh, func(*MCPGrant) error { return refused }, time.Hour); !errors.Is(err, refused) {
		t.Fatalf("a repeat within the grace skipped the check: %v", err)
	}
}
