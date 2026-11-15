package edge

import (
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

func hold(t *testing.T, h *harness, url, what string, until time.Time) {
	t.Helper()
	addr, err := state.ServerAddress(url)
	if err != nil {
		t.Fatal(err)
	}
	if what == "" {
		h.srv.Servers.Ready(addr)
		return
	}
	if err := h.srv.Servers.Set(state.ServerState{Address: addr, State: what, Since: time.Now(), Until: until}); err != nil {
		t.Fatal(err)
	}
}

// heldHarness has a backend of two addresses, sticky by cookie, and a
// second backend that shares the first address.
func heldHarness(t *testing.T) (*harness, string, string, *atomic.Int64, *atomic.Int64) {
	t.Helper()
	var ha, hb atomic.Int64
	var cookies atomic.Value
	a, b := nameServer(t, "a", &ha, &cookies), nameServer(t, "b", &hb, &cookies)
	h := newHarness(t, "backends:\n  app: {upstream: ["+a.URL+", "+b.URL+"], balance: {sticky: cookie, slow_start: 1m}}\n"+
		"  other: {upstream: ["+a.URL+", "+b.URL+"]}\n"+
		"routes:\n  shop.example.com: {backend: app}\n  other.example.com: {backend: other}\n")
	return h, a.URL, b.URL, &ha, &hb
}

func (h *harness) bodyOf(host, cookie string) (int, string, []*http.Cookie) {
	h.t.Helper()
	req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
	req.Host = host
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept-Language", "en")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := h.front.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b), resp.Cookies()
}

// A drained address takes no new requests, in every upstream that has it,
// but those of visitors stuck to it; one in maintenance not even those.
func TestDrainAndMaintenance(t *testing.T) {
	h, a, _, ha, _ := heldHarness(t)
	// A visitor stuck to a.
	var cookie string
	for range 4 {
		if _, body, cs := h.bodyOf("shop.example.com", ""); body == "a" && len(cs) > 0 {
			cookie = cs[0].Name + "=" + cs[0].Value
			break
		}
	}
	if cookie == "" {
		t.Fatal("no visitor stuck to a")
	}
	hold(t, h, a, state.ServerDrain, time.Time{})
	before := ha.Load()
	for _, host := range []string{"shop.example.com", "other.example.com"} {
		for range 6 {
			if _, body, _ := h.bodyOf(host, ""); body != "b" {
				t.Fatalf("%s: a drained address took a new visitor", host)
			}
		}
	}
	if _, body, _ := h.bodyOf("shop.example.com", cookie); body != "a" || ha.Load() != before+1 {
		t.Errorf("the visitor stuck to the drained address went to %s", body)
	}
	hold(t, h, a, state.ServerMaintenance, time.Time{})
	if _, body, cs := h.bodyOf("shop.example.com", cookie); body != "b" || len(cs) == 0 {
		t.Errorf("in maintenance, the stuck visitor went to %s", body)
	}
	// Ready again: it takes requests, slowly (slow_start).
	hold(t, h, a, "", time.Time{})
	h.bodyOf("shop.example.com", "")
	rt := h.srv.routes()
	for _, tg := range rt.backends["app"].targets {
		if isAddress(tg, a) && tg.upSince.Load() == 0 {
			t.Error("back from maintenance without a slow start")
		}
	}
}

// isAddress says t is the address url names.
func isAddress(t *target, url string) bool {
	a, _ := state.ServerAddress(url)
	return t.addr == a
}

// Every address in maintenance: 503, never one of them. Drained ones are
// the last resort; the upstream of one address too.
func TestEveryAddressHeld(t *testing.T) {
	h, a, b, _, _ := heldHarness(t)
	hold(t, h, a, state.ServerMaintenance, time.Time{})
	hold(t, h, b, state.ServerMaintenance, time.Time{})
	if code, _, _ := h.bodyOf("shop.example.com", ""); code != http.StatusServiceUnavailable {
		t.Errorf("every address in maintenance: %d", code)
	}
	hold(t, h, b, state.ServerDrain, time.Time{})
	if code, body, _ := h.bodyOf("shop.example.com", ""); code != 200 || body != "b" {
		t.Errorf("the drained one as the last resort: %d %q", code, body)
	}

	// The main upstream, one address: maintenance is 503, drain is served.
	hold(t, h, h.upstream.URL, state.ServerMaintenance, time.Time{})
	if code, _, _ := h.bodyOf("plain.example.com", ""); code != http.StatusServiceUnavailable {
		t.Errorf("the only address in maintenance: %d", code)
	}
	hold(t, h, h.upstream.URL, state.ServerDrain, time.Time{})
	if code, _, _ := h.bodyOf("plain.example.com", ""); code != 200 {
		t.Errorf("the only address drained: %d", code)
	}
}

// A hold with an end ends by itself.
func TestHeldUntil(t *testing.T) {
	h, a, _, _, _ := heldHarness(t)
	addr, _ := state.ServerAddress(a)
	hold(t, h, a, state.ServerMaintenance, time.Now().Add(time.Hour))
	if h.srv.heldState(addr) != state.ServerMaintenance {
		t.Fatal("not held")
	}
	hold(t, h, a, state.ServerMaintenance, time.Now().Add(-time.Second))
	if h.srv.heldState(addr) != "" || len(h.srv.Servers.List()) != 0 {
		t.Error("held past its end")
	}
}

// The guards the API asks: is it an address of an upstream, and would
// holding it leave one without an address for new requests.
func TestServerGuards(t *testing.T) {
	h, a, b, _, _ := heldHarness(t)
	addrA, _ := state.ServerAddress(a)
	addrB, _ := state.ServerAddress(b)
	if !h.srv.ServerKnown(addrA) || h.srv.ServerKnown("http://nowhere.example.com:80") {
		t.Error("known addresses")
	}
	if got := h.srv.WouldEmpty(addrA); len(got) != 0 {
		t.Errorf("a with b beside it: %v", got)
	}
	hold(t, h, b, state.ServerDrain, time.Time{})
	if got := h.srv.WouldEmpty(addrA); len(got) != 2 {
		t.Errorf("a, b drained: %v, want both backends", got)
	}
	main, _ := state.ServerAddress(h.upstream.URL)
	if got := h.srv.WouldEmpty(main); len(got) != 1 || got[0] != "the main upstream" {
		t.Errorf("the main upstream's only address: %v", got)
	}
	_ = addrB
}
