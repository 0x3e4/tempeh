package api

import (
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// Lifting a ban tempeh made for a client's reputation lets the client start
// over (its count of bans goes, so the next is no longer), and so does
// forgiving it; a ban an operator made stays when the client is forgiven.
func TestRepeatOffenderStartsOver(t *testing.T) {
	e := setup(t)
	e.a.Edge.Offenders, _ = state.NewOffenders("", time.Hour)
	addr := netip.MustParseAddr("198.51.100.7")
	key := state.OffenderKey(addr)
	offend := func() *state.Ban {
		t.Helper()
		b, err := e.a.Edge.Bans.Add("ip", addr.String(), state.OffenderReason+"ban 3 in a row, reputation 310 >= 300", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.a.Edge.Offenders.Record(key, 3, b.Expires); err != nil {
			t.Fatal(err)
		}
		return b
	}

	b := offend()
	if code := e.call("DELETE", "/v1/bans/"+b.ID, "admin", nil, nil); code != http.StatusNoContent {
		t.Fatalf("unban: %d", code)
	}
	if n := e.a.Edge.Offenders.Count(key); n != 0 {
		t.Fatalf("still counted after its ban was lifted: %d", n)
	}

	offend()
	mine, _ := e.a.Edge.Bans.Add("ip", addr.String(), "an operator's", time.Hour)
	if code := e.call("POST", "/v1/clients/"+addr.String()+"/forgive", "admin", nil, nil); code != http.StatusNoContent {
		t.Fatalf("forgive: %d", code)
	}
	left := e.a.Edge.Bans.List()
	if e.a.Edge.Offenders.Count(key) != 0 || len(left) != 1 || left[0].ID != mine.ID {
		t.Fatalf("after forgiving: count %d, bans %+v", e.a.Edge.Offenders.Count(key), left)
	}
}
