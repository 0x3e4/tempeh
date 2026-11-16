package privacy

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A day's pseudonyms are the same on every worker that shares the key, a
// new day gives new ones, and an earlier day's key cannot be had from the
// file: it holds only today's.
func TestPseudonymsRotate(t *testing.T) {
	file := File(filepath.Join(t.TempDir(), "privacy.json"))
	day := time.Date(2026, 11, 14, 23, 0, 0, 0, time.UTC)
	clock := func() time.Time { return day }
	a, err := newAt(file, clock)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newAt(file, clock) // another worker, the same file
	if err != nil {
		t.Fatal(err)
	}
	p1, p2 := a.Of("203.0.113.7"), b.Of("203.0.113.7")
	if p1 != p2 || !IsPseudonym(p1) || len(p1) != 15 || p1 == a.Of("203.0.113.8") {
		t.Fatalf("pseudonyms %q %q", p1, p2)
	}
	if got, ok := a.Address(p1); !ok || got != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("address of %s: %v %v", p1, got, ok)
	}
	if b.Of("::ffff:203.0.113.7") != p1 {
		t.Fatal("a mapped address has another pseudonym")
	}
	if n := a.Of("2001:db8:1::/48"); len(n) != 16 || n[:4] != "net-" || n != a.Of("2001:db8:1:0:5::/48") {
		t.Fatalf("network pseudonym %q", n)
	}
	if a.Of("not an address") != "not an address" || a.Of(p1) != p1 {
		t.Fatal("non-addresses and pseudonyms come back as they are")
	}
	raw, _ := file.Load()
	var before state
	_ = json.Unmarshal([]byte(raw), &before)

	// The next day: new pseudonyms; yesterday's still resolve on this
	// worker, for a while; the file holds only the new key, which is a hash
	// of the old one and does not give it back.
	day = day.Add(2 * time.Hour)
	q := a.Of("203.0.113.7")
	if q == p1 {
		t.Fatal("the same pseudonym on the next day")
	}
	if _, ok := a.Address(p1); !ok {
		t.Fatal("yesterday's pseudonym forgotten at once")
	}
	raw, _ = file.Load()
	var after state
	_ = json.Unmarshal([]byte(raw), &after)
	oldKey, _ := hex.DecodeString(before.Key)
	newKey, _ := hex.DecodeString(after.Key)
	if after.Day != "2026-11-15" || hmac.Equal(oldKey, newKey) || !hmac.Equal(mac(oldKey, []byte("next day")), newKey) {
		t.Fatalf("the file after the day changed: %+v", after)
	}
	if after.Stable != before.Stable {
		t.Fatal("the stable key changed")
	}
	// The other worker catches up on its own, and agrees.
	if err := b.Sync(); err != nil || b.Of("203.0.113.7") != q {
		t.Fatalf("the other worker: %v", err)
	}
	// Two days on, the first day's pseudonyms resolve no more.
	day = day.Add(48 * time.Hour)
	if _, ok := a.Address(p1); ok {
		t.Fatal("an old day's pseudonym still resolves")
	}
	if a.Stable("203.0.113.0/24") != b.Stable("203.0.113.0/24") || a.Stable("x")[:3] != "st-" {
		t.Fatal("stable pseudonyms")
	}
}

// Without a store, every start makes a new key.
func TestPseudonymsInMemory(t *testing.T) {
	a, _ := New(nil)
	b, _ := New(nil)
	if a.Of("203.0.113.7") == b.Of("203.0.113.7") {
		t.Fatal("two starts without a store gave the same pseudonym")
	}
	var none *Pseudonyms
	if none.Of("203.0.113.7") != "203.0.113.7" {
		t.Fatal("a nil Pseudonyms changes addresses")
	}
}

// Regression: what resolves is bounded, but never closed to new clients. A
// client seen after the bound pushes the oldest out, not itself; addresses
// named without remembering (from headers) push nothing out.
func TestPseudonymsResolveTheLatest(t *testing.T) {
	p, _ := New(nil)
	p.maxKeep = 100
	early := p.Of("198.51.100.1")
	for i := range 150 {
		p.Of(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String())
	}
	late := p.Of("198.51.100.2")
	if a, ok := p.Address(late); !ok || a.String() != "198.51.100.2" {
		t.Fatalf("a client seen after the bound does not resolve: %v %v", a, ok)
	}
	for i := range 250 {
		p.Name(netip.AddrFrom4([4]byte{172, 16, byte(i >> 8), byte(i)}).String())
	}
	if _, ok := p.Address(late); !ok {
		t.Fatal("named addresses pushed a client out")
	}
	if p.Name("192.0.2.9") != p.Of("192.0.2.9") {
		t.Fatal("Name and Of give different pseudonyms")
	}
	for i := range 250 {
		p.Of(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}).String())
	}
	if _, ok := p.Address(early); ok {
		t.Fatal("the bound holds nothing back")
	}
}

// Text names every address in a line by its pseudonym: a list, a Forwarded
// header, an address with its port, and net/http's log lines, where the
// port runs on into the message.
func TestPseudonymsText(t *testing.T) {
	p, _ := New(nil)
	for _, in := range []string{
		"203.0.113.7, 2001:db8::1",
		"for=203.0.113.7;proto=https, for=\"[2001:db8::1]:443\"",
		"203.0.113.7:51234",
		"http: TLS handshake error from 203.0.113.7:51234: tls: handshake message of length 6646892 bytes exceeds maximum",
		"http: TLS handshake error from [2001:db8::1]:51234: EOF",
	} {
		got := p.Text(in)
		if strings.Contains(got, "203.0.113") || strings.Contains(got, "2001:db8") || !strings.Contains(got, "ip-") {
			t.Errorf("%q -> %q", in, got)
		}
	}
	if got := p.Text("deadline 10:30 and version 1.2.3"); got != "deadline 10:30 and version 1.2.3" {
		t.Errorf("text without an address changed: %q", got)
	}
	var none *Pseudonyms
	if none.Text("203.0.113.7") != "203.0.113.7" {
		t.Error("a nil Pseudonyms changes text")
	}
}

func newAt(s Store, now func() time.Time) (*Pseudonyms, error) {
	p := &Pseudonyms{store: s, now: now}
	return p.init()
}
