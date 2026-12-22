package state

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func newSignedIn(t *testing.T, file string, now *time.Time) *SignedIn {
	t.Helper()
	s, err := NewSignedIn(file)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return *now }
	return s
}

// use is someone using the dashboard from addr.
func (s *SignedIn) use(t *testing.T, addr string) bool {
	t.Helper()
	p, due := s.Due(netip.MustParseAddr(addr))
	if due {
		if err := s.Keep(p); err != nil {
			t.Fatal(err)
		}
	}
	return due
}

func from(s *SignedIn) (out []string) {
	for _, p := range s.From() {
		out = append(out, p.String())
	}
	return out
}

func TestSignedIn(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	file := filepath.Join(t.TempDir(), "signed-in.json")
	a, b := newSignedIn(t, file, &now), newSignedIn(t, file, &now)
	for addr, want := range map[string]bool{"8.8.8.8": true, "::ffff:8.8.4.4": true, "2001:4860:1:2::5": true, "192.168.1.7": false, "127.0.0.1": false, "::1": false} {
		if a.use(t, addr) != want {
			t.Errorf("%s: written down %v, want %v", addr, !want, want)
		}
	}
	want := []string{"8.8.4.4/32", "8.8.8.8/32", "2001:4860:1:2::/64"}
	if got := from(a); !slices.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
	if err := b.Refresh(); err != nil || !slices.Equal(from(b), want) {
		t.Fatalf("another worker: %v, %v", from(b), err)
	}
	// Once an hour, by whichever worker.
	if now = now.Add(59 * time.Minute); a.use(t, "8.8.8.8") || b.use(t, "2001:4860:1:2::77") {
		t.Fatal("written again within the hour")
	}
	if now = now.Add(time.Minute); !a.use(t, "8.8.8.8") {
		t.Fatal("not written again after an hour")
	}
	// A day after its last use, which was up to an hour after it was
	// written down, an address goes: at once from From, and from the file
	// with the next Prune, by whichever worker.
	was := time.Now().Add(-time.Hour).Truncate(time.Second)
	old := func() {
		t.Helper()
		if err := os.Chtimes(file, was, was); err != nil {
			t.Fatal(err)
		}
	}
	written := func() bool {
		t.Helper()
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		return !info.ModTime().Equal(was)
	}
	old()
	now = now.Add(23*time.Hour + 59*time.Minute) // the /64 and 8.8.4.4 were used 24h ago
	if err := b.Prune(); err != nil || !slices.Equal(from(a), want) || written() {
		t.Fatalf("within a day: %v, %v, written %v", from(a), err, written())
	}
	now = now.Add(time.Minute + time.Second)
	if got := from(a); !slices.Equal(got, []string{"8.8.8.8/32"}) {
		t.Fatalf("after a day: %v", got)
	}
	if err := b.Prune(); err != nil || len(b.r.Snapshot()) != 1 {
		t.Fatalf("%v, %v", err, b.r.Snapshot())
	}
	if err := a.Refresh(); err != nil || len(a.r.Snapshot()) != 1 {
		t.Fatalf("%v, %v", err, a.r.Snapshot())
	}
	now = now.Add(time.Hour)
	if err := a.Prune(); err != nil || len(a.r.Snapshot()) != 0 {
		t.Fatalf("%v, %v", err, a.r.Snapshot())
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "{}" {
		t.Fatalf("the file: %s, %v", data, err)
	}
	old()
	if err := a.Prune(); err != nil || written() {
		t.Fatalf("written with nothing to remove, %v", err)
	}
}

// A write that failed is not tried on every request.
func TestSignedInRetry(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	s := newSignedIn(t, "", &now)
	addr := netip.MustParseAddr("8.8.8.8")
	for i, want := range []bool{true, false} {
		if _, due := s.Due(addr); due != want {
			t.Fatalf("%d: due %v", i, due)
		}
	}
	if now = now.Add(signedInRetry); !s.use(t, "8.8.8.8") {
		t.Fatal("not tried again")
	}
	s.Pend()
	if err := s.Keep(netip.MustParsePrefix("8.8.4.4/32")); err != ErrNotShared {
		t.Fatal(err)
	}
	var none *SignedIn
	if _, due := none.Due(addr); due || none.From() != nil || none.Prune() != nil {
		t.Fatal("a nil table keeps something")
	}
}

// Full, the one longest out of use makes room.
func TestSignedInFull(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	s := newSignedIn(t, "", &now)
	for i := range maxSignedIn + 1 {
		now = now.Add(time.Second)
		if !s.use(t, fmt.Sprintf("8.8.%d.%d", i>>8, i&255)) {
			t.Fatal(i)
		}
	}
	got := from(s)
	if len(got) != maxSignedIn || slices.Contains(got, "8.8.0.0/32") || !slices.Contains(got, "8.8.3.232/32") {
		t.Fatalf("%d kept, %s first", len(got), got[0])
	}
}

func TestSignedInOverAStore(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	st := &memStore{m: map[string]string{}}
	a, b := newSignedIn(t, "", &now), newSignedIn(t, "", &now)
	for _, s := range []*SignedIn{a, b} {
		if err := s.Share(st); err != nil {
			t.Fatal(err)
		}
	}
	a.use(t, "8.8.8.8")
	if err := b.Refresh(); err != nil || !slices.Equal(from(b), []string{"8.8.8.8/32"}) {
		t.Fatalf("%v, %v", from(b), err)
	}
	now = now.Add(SignedInFor + time.Second)
	b.use(t, "8.8.4.4") // and the old one goes
	if err := a.Refresh(); err != nil || len(a.r.Snapshot()) != 1 || len(st.m) != 1 {
		t.Fatalf("%v, %v", a.r.Snapshot(), err)
	}
	// What a file or Redis may not hold is left out.
	st.Put("8.8.8.8", `{"at":"2027-01-03T13:00:00Z"}`, "8.8.8.8/24", `{"at":"2027-01-03T13:00:00Z"}`, "9.9.9.9/32", `{}`)
	if err := a.Refresh(); err != nil || len(a.r.Snapshot()) != 1 {
		t.Fatalf("%v, %v", a.r.Snapshot(), err)
	}
}

func TestBanSource(t *testing.T) {
	b, _ := NewBans("")
	for reason, want := range map[string]string{"": FromPerson, "scans": FromPerson, "about MCP: x": FromPerson, MCPReason + "x": FromMCP,
		OffenderReason + "x": FromOffender, CanaryReason + "x": FromCanary} {
		ban, err := b.Add("ip", "8.8.8.8", reason, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if got := ban.Source(); got != want || !slices.Contains(BanSources, got) {
			t.Errorf("%q: %s, want %s", reason, got, want)
		}
	}
}

// Active leaves out what has expired, and writes nothing.
func TestBansActive(t *testing.T) {
	b, _ := NewBans("")
	b.Add("ip", "8.8.8.8", "", time.Hour)
	b.Add("ip", "8.8.4.4", "", 0)
	b.Add("ja4", "t13d1516h2_8daaf6152771_b186095e22b6", "", time.Hour)
	if n := len(b.Active()); n != 3 {
		t.Fatal(n)
	}
	gen := b.Gen()
	b.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if got := b.Active(); len(got) != 1 || got[0].Value != "8.8.4.4" || b.Gen() != gen {
		t.Fatalf("%+v, changed: %v", got, b.Gen() != gen)
	}
}
