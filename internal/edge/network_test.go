package edge

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/geo"
	"github.com/0x3e4/tempeh/internal/geo/geotest"
	"github.com/0x3e4/tempeh/internal/privacy"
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

// An IPv4 client in a hosting network is counted in its /24: a scraper
// taking the next cloud address meets what the others earned. Outside
// hosting networks an IPv4 address stays the only unit.
func TestNetworkRotationIPv4(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1/32]\n")
	file := filepath.Join(t.TempDir(), "asn.mmdb")
	os.WriteFile(file, geotest.ASN(), 0o644) // Hetzner for the lower half of IPv4
	db, err := geo.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Networks = db
	hdr := func(addr string) map[string]string {
		m := map[string]string{"X-Forwarded-For": addr}
		for k, v := range browserHeaders {
			m[k] = v
		}
		return m
	}
	for i := 1; i <= 10; i++ {
		_, ev := h.get("/page", hdr(fmt.Sprintf("10.1.2.%d", i)))
		c := ev.Request.Client
		near := func(n int) bool { return n >= i-1 && n <= i+1 }
		if !c.Hosting || c.Net != "10.1.2.0/24" || !near(c.NetAlikeClients1m) || !near(c.NetClients1m) || c.NetRate1m != i {
			t.Fatalf("request %d: %+v", i, c)
		}
		fired := findMatch(ev, "network-rotation") != nil
		if i <= 6 && fired || i == 10 && !fired {
			t.Errorf("request %d (%d look-alike addresses): network-rotation fired %v", i, c.NetAlikeClients1m, fired)
		}
	}
	// The same address written as IPv4 in IPv6 is the same network.
	_, ev := h.get("/page", hdr("::ffff:10.1.2.77"))
	if c := ev.Request.Client; c.Net != "10.1.2.0/24" {
		t.Errorf("IPv4 in IPv6: %+v", c)
	}
	// Not a hosting network: no network.
	_, ev = h.get("/page", hdr("198.51.100.7"))
	if c := ev.Request.Client; c.Hosting || c.Net != "" || c.NetClients1m != 0 {
		t.Errorf("IPv4 outside hosting: %+v", c)
	}
	// What the addresses earn stays with the /24.
	for i := 1; i <= 12; i++ {
		h.get("/.env", hdr(fmt.Sprintf("10.1.3.%d", i)))
	}
	_, ev = h.get("/page", hdr("10.1.3.200"))
	if c := ev.Request.Client; c.Penalty != 0 || c.NetPenalty < 250 || findMatch(ev, "network-reputation") == nil {
		t.Errorf("a new address of a /24 with a bad name: %+v %s", c, rules(ev))
	}

	// A verified bot counts in no network, IPv4 or IPv6: it lends none
	// clients, and none of its penalty.
	for _, addr := range []string{"10.1.4.1", "2001:db8:a:1::1"} {
		bot := &engine.Request{ClientIP: addr, Client: engine.ClientInfo{Hosting: true, BotVerified: true}}
		h.srv.observeNet(bot, netip.MustParseAddr(addr), false)
		if bot.Client.Net != "" || bot.Client.NetClients1m != 0 {
			t.Errorf("verified bot at %s: %+v", addr, bot.Client)
		}
	}

	// With pseudonyms the /24 is a net-… name, and what its addresses
	// earn lands where the next one looks.
	ps := newHarness(t, "trusted_proxies: [127.0.0.1/32]\n")
	ps.srv.Networks = db
	ps.srv.Privacy, _ = privacy.New(nil)
	for i := 1; i <= 12; i++ {
		ps.get("/.env", hdr(fmt.Sprintf("10.1.5.%d", i)))
	}
	_, ev = ps.get("/page", hdr("10.1.5.200"))
	if c := ev.Request.Client; !strings.HasPrefix(c.Net, "net-") || c.NetPenalty < 250 || findMatch(ev, "network-reputation") == nil {
		t.Errorf("pseudonymized /24: %+v %s", c, rules(ev))
	}

	// network_prefix_v4: 0 counts no IPv4 network.
	off := newHarness(t, "trusted_proxies: [127.0.0.1/32]\nswarms:\n  network_prefix_v4: 0\n")
	off.srv.Networks = db
	_, ev = off.get("/page", hdr("10.1.2.1"))
	if c := ev.Request.Client; !c.Hosting || c.Net != "" {
		t.Errorf("turned off: %+v", c)
	}
}
