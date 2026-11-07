package edge

import (
	"fmt"
	"testing"
)

// A client rotating through the /64s of one /48 starts each clean, but its
// network counts all of them, and remembers what they earned.
func TestNetworkRotation(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1/32]\n")
	hdr := func(addr string) map[string]string {
		m := map[string]string{"X-Forwarded-For": addr}
		for k, v := range browserHeaders {
			m[k] = v
		}
		return m
	}
	for i := 1; i <= 10; i++ {
		_, ev := h.get("/page", hdr(fmt.Sprintf("2001:db8:7:%x::1", i)))
		c := ev.Request.Client
		// /64s are counted by an estimate (HyperLogLog): off by one at most here.
		near := func(n int) bool { return n >= i-1 && n <= i+1 }
		if c.Net != "2001:db8:7::/48" || !near(c.NetAlikeClients1m) || !near(c.NetClients1m) || c.NetRate1m != i {
			t.Fatalf("request %d: %+v", i, c)
		}
		fired := findMatch(ev, "network-rotation") != nil
		if i <= 6 && fired || i == 10 && !fired {
			t.Errorf("request %d (%d look-alike /64s): network-rotation fired %v", i, c.NetAlikeClients1m, fired)
		}
	}
	// Another network, and an IPv4 client, start from nothing.
	_, ev := h.get("/page", hdr("2001:db8:8:1::1"))
	if c := ev.Request.Client; c.Net != "2001:db8:8::/48" || c.NetClients1m != 1 {
		t.Errorf("another network: %+v", c)
	}
	_, ev = h.get("/page", hdr("198.51.100.7"))
	if c := ev.Request.Client; c.Net != "" || c.NetClients1m != 0 {
		t.Errorf("IPv4: %+v", c)
	}
	// What the /64s earn stays with the network: a new /64 meets it.
	for i := 1; i <= 12; i++ {
		h.get("/.env", hdr(fmt.Sprintf("2001:db8:9:%x::1", i)))
	}
	_, ev = h.get("/page", hdr("2001:db8:9:ff::1"))
	if c := ev.Request.Client; c.Penalty != 0 || c.NetPenalty < 250 || findMatch(ev, "network-reputation") == nil {
		t.Errorf("a new /64 of a network with a bad name: %+v %s", c, rules(ev))
	}
}
