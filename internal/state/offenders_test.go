package state

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A client is remembered by its address or /64, counts its bans in a row,
// and starts over once it kept clear of trouble for the forget time after
// its last ban; the count survives a restart.
func TestOffenders(t *testing.T) {
	file := filepath.Join(t.TempDir(), "offenders.json")
	o, err := NewOffenders(file, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }
	v6 := OffenderKey(netip.MustParseAddr("2001:db8:1:2:3:4:5:6"))
	v4 := OffenderKey(netip.MustParseAddr("203.0.113.7"))
	if v6.String() != "2001:db8:1:2::/64" || v4.String() != "203.0.113.7/32" {
		t.Fatalf("keys %s %s", v6, v4)
	}
	if o.Count(v6) != 0 {
		t.Fatal("a stranger counts")
	}
	if err := o.Record(v6, 1, now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := o.Record(v6, 2, now.Add(20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := o.Count(OffenderKey(netip.MustParseAddr("2001:db8:1:2::99"))); n != 2 {
		t.Fatalf("the same /64: %d", n)
	}

	// After a restart, still there.
	again, err := NewOffenders(file, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	again.now = o.now
	if again.Count(v6) != 2 {
		t.Fatal("forgotten in a restart")
	}

	// A day clear of trouble after the last ban ended: it starts over.
	now = now.Add(20*time.Minute + 24*time.Hour + time.Second)
	if o.Count(v6) != 0 {
		t.Fatal("still counted after the forget time")
	}

	// Forget lets it start over at once.
	now = time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	if ok, err := o.Forget(v6); !ok || err != nil || o.Count(v6) != 0 {
		t.Fatalf("forget: %v %v", ok, err)
	}
}

// When the table is full, those whose time to be forgotten has come make
// room.
func TestOffendersFull(t *testing.T) {
	o, _ := NewOffenders("", time.Hour)
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }
	old := map[string]Offence{}
	for i := range maxOffenders {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
		old[p.String()] = Offence{Count: 1, Until: now.Add(-2 * time.Hour)}
	}
	if err := o.r.Put(old, false); err != nil {
		t.Fatal(err)
	}
	fresh := OffenderKey(netip.MustParseAddr("198.51.100.1"))
	if err := o.Record(fresh, 1, now.Add(time.Minute)); err != nil {
		t.Fatalf("a full table made no room: %v", err)
	}
	if o.Count(fresh) != 1 || o.Len() != 1 {
		t.Fatalf("after pruning: %d entries", o.Len())
	}
}

// Regression: a client is forgotten once forget has passed after its last
// ban, not only when the table is full: a record kept longer says who was
// banned long after it matters (with pseudonyms, to whoever holds the key
// file, which can test addresses against it).
func TestOffendersForgottenInTime(t *testing.T) {
	o, _ := NewOffenders(filepath.Join(t.TempDir(), "offenders.json"), time.Hour)
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }
	first := OffenderKey(netip.MustParseAddr("203.0.113.50"))
	if err := o.Record(first, 1, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * 24 * time.Hour)
	if err := o.Prune(); err != nil {
		t.Fatal(err)
	}
	if o.Len() != 0 {
		t.Fatalf("a client past forget is still kept: %d", o.Len())
	}
	again, _ := NewOffenders(o.r.file, time.Hour)
	if again.Len() != 0 {
		t.Fatal("the file still holds it")
	}
	// Recording another forgets the due ones too, without a Prune.
	o.Record(first, 1, now.Add(time.Minute))
	now = now.Add(2 * time.Hour)
	o.Record(OffenderKey(netip.MustParseAddr("198.51.100.1")), 1, now.Add(time.Minute))
	if o.Len() != 1 || o.Count(first) != 0 {
		t.Fatalf("after recording another: %d kept", o.Len())
	}
}

// Under a key of its own (privacy.addresses: pseudonymize), the file holds
// pseudonyms, not addresses, and still counts.
func TestOffendersKeptUnder(t *testing.T) {
	file := filepath.Join(t.TempDir(), "offenders.json")
	o, _ := NewOffenders(file, time.Hour)
	o.KeepUnder(func(p netip.Prefix) string {
		return "st-" + map[string]string{"203.0.113.7/32": "aaaaaaaaaaaa"}[p.String()]
	})
	p := OffenderKey(netip.MustParseAddr("203.0.113.7"))
	if err := o.Record(p, 2, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	again, _ := NewOffenders(file, time.Hour)
	again.KeepUnder(o.keyOf)
	if again.Count(p) != 2 {
		t.Fatal("not counted under its pseudonym after a restart")
	}
	if b, _ := os.ReadFile(file); strings.Contains(string(b), "203.0.113.7") || !strings.Contains(string(b), "st-aaaaaaaaaaaa") {
		t.Fatalf("the file: %s", b)
	}
}
