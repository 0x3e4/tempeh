package edge

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/state"
)

// With pseudonyms, what tempeh keeps names no address: the event (its
// client, its forwarding headers, its network), the logs of a ban; the
// upstream still gets the address, and the pseudonym resolves on this
// worker.
func TestPrivacyPseudonymizes(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nstate: {offender_bans: {penalty: 100, first: 1m, max: 4m}}\n")
	h.srv.Privacy, _ = privacy.New(nil)
	h.srv.Offenders, _ = state.NewOffenders("", time.Hour)
	var logs bytes.Buffer
	h.srv.log = slog.New(slog.NewTextHandler(&logs, nil))

	const client = "2001:db8:5:6::7"
	_, ev := h.get("/page", map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "X-Forwarded-For": "198.51.100.9, " + client})
	r := ev.Request
	if !privacy.IsPseudonym(r.ClientIP) || strings.Contains(r.Headers["x-forwarded-for"], "198.51.100.9") ||
		strings.Count(r.Headers["x-forwarded-for"], "ip-") != 2 {
		t.Fatalf("event: client %q, x-forwarded-for %q", r.ClientIP, r.Headers["x-forwarded-for"])
	}
	if r.Client.Net != "" && !strings.HasPrefix(r.Client.Net, "net-") {
		t.Fatalf("network %q", r.Client.Net)
	}
	if got := h.lastHdr.Get("X-Forwarded-For"); !strings.Contains(got, client) {
		t.Fatalf("the upstream lost the address: %q", got)
	}
	if a, ok := h.srv.Privacy.Address(r.ClientIP); !ok || a != netip.MustParseAddr(client) {
		t.Fatalf("the pseudonym does not resolve: %v %v", a, ok)
	}

	// A repeat offender: banned by its address (bans hold what they
	// block), logged and kept by pseudonym.
	for range 10 {
		h.get("/.env", map[string]string{"User-Agent": browserUA, "X-Forwarded-For": "203.0.113.50"})
	}
	if offenderBan(h, "203.0.113.50") == nil {
		t.Fatal("not banned")
	}
	if strings.Contains(logs.String(), "203.0.113.50") || !strings.Contains(logs.String(), "repeat offender banned") {
		t.Fatalf("the log names the address:\n%s", logs.String())
	}
	if h.srv.Offenders.Len() != 1 || h.srv.Offenders.Count(state.OffenderKey(netip.MustParseAddr("203.0.113.50"))) != 1 {
		t.Fatal("the offender is not counted")
	}
	// Its requests while banned name the ban, not the address it holds.
	_, ev = h.get("/page", map[string]string{"User-Agent": browserUA, "X-Forwarded-For": "203.0.113.50"})
	if ev.Ban == "" || !strings.Contains(ev.Decision.Reason, "ip-") {
		t.Fatalf("ban hit: ban %q, reason %q", ev.Ban, ev.Decision.Reason)
	}
	for _, ev := range h.srv.Events.Recent(50, nil) {
		data, _ := json.Marshal(ev)
		if strings.Contains(string(data), "203.0.113") || strings.Contains(string(data), "2001:db8") {
			t.Fatalf("an event names an address: %s", data)
		}
	}
}

// Regression: the addresses a client writes into X-Forwarded-For are
// pseudonymized but not remembered for resolving, so one client cannot fill
// what resolves with a long list and keep other clients from being acted
// on by pseudonym.
// The MCP rate of a client without a session is shared through Redis: with
// pseudonyms its key names the pseudonym, not the address, and still
// counts the client's messages together.
func TestPrivacyMCPRateKeys(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nmcp:\n  endpoints:\n    - {host: 127.0.0.1, path: /mcp}\n")
	h.srv.Privacy, _ = privacy.New(nil)
	h.srv.mcpRates.Share()
	for _, addr := range []string{"203.0.113.77", "2001:db8:5:6::7"} {
		hdr := map[string]string{"X-Forwarded-For": addr}
		for k, v := range sdk {
			hdr[k] = v
		}
		var ev events.Event
		for range 2 {
			_, ev = h.mcp("/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, hdr, "Mcp-Session-Id")
		}
		if ev.Request.MCP.Rate1m != 2 {
			t.Errorf("%s: rate %d, want 2", addr, ev.Request.MCP.Rate1m)
		}
	}
	for _, e := range h.srv.mcpRates.Export(time.Now()) {
		if strings.Contains(e.Key, "203.0.113") || strings.Contains(e.Key, "2001:db8") ||
			!strings.Contains(e.Key, "\x00ip-") && !strings.Contains(e.Key, "\x00net-") {
			t.Errorf("shared key %q", e.Key)
		}
	}
}

func TestPrivacyHeaderAddressesNotRemembered(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Privacy, _ = privacy.New(nil)
	xff := make([]string, 200)
	for i := range xff {
		xff[i] = netip.AddrFrom4([4]byte{10, 9, byte(i >> 8), byte(i)}).String()
	}
	_, ev := h.get("/page", map[string]string{"User-Agent": browserUA, "X-Forwarded-For": strings.Join(xff, ", ")})
	if strings.Contains(ev.Request.Headers["x-forwarded-for"], "10.9.") {
		t.Fatal("a header address was kept")
	}
	if _, ok := h.srv.Privacy.Address(h.srv.Privacy.Name("10.9.0.7")); ok {
		t.Fatal("a header address resolves")
	}
	if _, ok := h.srv.Privacy.Address(ev.Request.ClientIP); !ok {
		t.Fatal("the client does not resolve")
	}
}

// The counts shared through Redis go under the client's pseudonym and come
// back to the client; a pseudonym this worker never saw is no client.
func TestPrivacySharedNames(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Privacy, _ = privacy.New(nil)
	k := state.Key(netip.MustParseAddr("2001:db8:9::1"))
	name := h.srv.clientName(k)
	if !privacy.IsPseudonym(name) || strings.Contains(name, "2001") {
		t.Fatalf("shared name %q", name)
	}
	if back, ok := h.srv.clientOf(name); !ok || back != k {
		t.Fatalf("back: %v %v", back, ok)
	}
	if _, ok := h.srv.clientOf("ip-aaaaaaaaaaaa"); ok {
		t.Fatal("a pseudonym never seen resolved")
	}
	// Forwarding headers in all their shapes.
	got := h.srv.pseudonymizeText(`for=192.0.2.60;proto=https;by="[2001:db8::17]:8080", 198.51.100.1:443, unknown`)
	if strings.Contains(got, "192.0.2.60") || strings.Contains(got, "2001:db8::17") || strings.Contains(got, "198.51.100.1") ||
		!strings.Contains(got, "proto=https") || !strings.Contains(got, "unknown") {
		t.Fatalf("forwarding header: %s", got)
	}
}
