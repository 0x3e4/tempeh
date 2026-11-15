package edge

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/state"
)

func TestOffenderTTL(t *testing.T) {
	for before, want := range []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute, 90 * time.Minute, 90 * time.Minute} {
		if got := offenderTTL(10*time.Minute, 90*time.Minute, before); got != want {
			t.Errorf("after %d bans: %s, want %s", before, got, want)
		}
	}
	if got := offenderTTL(time.Minute, 720*time.Hour, 1000); got != 720*time.Hour {
		t.Errorf("many bans: %s", got)
	}
}

// offenderHarness is a harness whose clients come through a trusted proxy,
// banned at reputation 100 for a minute, twice as long each time, up to
// four.
func offenderHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nstate: {offender_bans: {penalty: 100, first: 1m, max: 4m}}\n")
	h.srv.Offenders, _ = state.NewOffenders("", time.Hour)
	return h
}

// probe sends what the default rules block, from client.
func (h *harness) probe(client string) events.Event {
	h.t.Helper()
	_, ev := h.get("/.env", map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "X-Forwarded-For": client})
	return ev
}

// offenderBan is the ban tempeh made for client, if any.
func offenderBan(h *harness, value string) *state.Ban {
	for _, b := range h.srv.Bans.List() {
		if b.Value == value && strings.HasPrefix(b.Reason, state.OffenderReason) {
			return &b
		}
	}
	return nil
}

// A client that reaches the penalty is banned; one that comes back to it
// after its ban is banned twice as long, up to max.
func TestRepeatOffenders(t *testing.T) {
	h := offenderHarness(t)
	const client = "198.51.100.7"
	var banned events.Event
	for i := range 10 {
		ev := h.probe(client)
		if offenderBan(h, client) != nil {
			banned = ev
			break
		}
		if i == 9 {
			t.Fatal("never banned")
		}
	}
	if !slices.ContainsFunc(banned.Decision.Matches, func(m engine.Match) bool {
		return m.Rule == "state.offender_ban" && strings.Contains(m.Title, "banned for 1m0s: ban 1 in a row")
	}) {
		t.Fatalf("the trace does not say so: %+v", banned.Decision.Matches)
	}
	// The ban holds: the next request is refused by it, and earns nothing.
	if ev := h.probe(client); ev.Ban == "" {
		t.Fatalf("not refused by the ban: %+v", ev.Decision)
	}

	for n, want := range []time.Duration{2 * time.Minute, 4 * time.Minute, 4 * time.Minute} {
		// Its ban ends (taken out here, not lifted: no starting over), and it
		// misbehaves again.
		b := offenderBan(h, client)
		if _, err := h.srv.Bans.Remove(b.ID); err != nil {
			t.Fatal(err)
		}
		h.probe(client)
		b = offenderBan(h, client)
		if b == nil {
			t.Fatalf("ban %d: not banned again", n+2)
		}
		if got := b.Expires.Sub(b.Created).Round(time.Second); got != want || !strings.Contains(b.Reason, "ban "+string(rune('2'+n))+" in a row") {
			t.Fatalf("ban %d: %s %q, want %s", n+2, got, b.Reason, want)
		}
	}

	// An IPv6 client is banned by its /64.
	for range 10 {
		h.probe("2001:db8:7:7::1")
	}
	if offenderBan(h, "2001:db8:7:7::/64") == nil {
		t.Fatal("an IPv6 client was not banned by its /64")
	}
}

// Never banned: private ranges (a load balancer missing from
// trusted_proxies would take everyone along), trusted proxies, and with the
// penalty 0 nobody.
func TestRepeatOffendersSpared(t *testing.T) {
	h := offenderHarness(t)
	for range 10 {
		h.probe("10.1.2.3")
	}
	if len(h.srv.Bans.List()) != 0 {
		t.Fatalf("a private address was banned: %+v", h.srv.Bans.List())
	}

	off := newHarness(t, "trusted_proxies: [127.0.0.1]\nstate: {offender_bans: {penalty: 0}}\n")
	off.srv.Offenders, _ = state.NewOffenders("", time.Hour)
	for range 10 {
		off.probe("198.51.100.8")
	}
	if len(off.srv.Bans.List()) != 0 {
		t.Fatal("banned with offender_bans off")
	}
}

// Past max_active or per_minute, a client that reaches the penalty is not
// banned, and its reputation goes on blocking it; the skip is counted.
func TestRepeatOffendersBounded(t *testing.T) {
	for _, c := range []struct{ name, bounds string }{
		{"max_active", "max_active: 1, per_minute: 60"},
		{"per_minute", "max_active: 100, per_minute: 1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, "trusted_proxies: [127.0.0.1]\nstate: {offender_bans: {penalty: 100, first: 1m, max: 4m, "+c.bounds+"}}\n")
			h.srv.Offenders, _ = state.NewOffenders("", time.Hour)
			for i := 0; offenderBan(h, "198.51.100.1") == nil; i++ {
				if i == 10 {
					t.Fatal("the first client was never banned")
				}
				h.probe("198.51.100.1")
			}
			var last events.Event
			for range 10 {
				last = h.probe("198.51.100.2")
			}
			if offenderBan(h, "198.51.100.2") != nil {
				t.Fatal("banned past the bound")
			}
			if last.Decision.Action != engine.ActionBlock {
				t.Errorf("the client past the bound: %s", last.Decision.Action)
			}
			if h.srv.Counters.OffenderBansSkipped.Load() == 0 {
				t.Error("the skip was not counted")
			}
		})
	}
}
