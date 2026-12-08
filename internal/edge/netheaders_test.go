package edge

import (
	"net/netip"
	"strings"
	"testing"
)

// What network tells the upstream of an IPv6 client behind a trusted
// proxy: its country, and in place of its address a pseudo IPv4 in
// X-Real-IP, True-Client-IP and X-Forwarded-For, the address itself in
// X-Tempeh-Client-IPv6. What the client sent under those names, in any
// spelling, does not get through.
func TestTellUpstreamOverwrite(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\ngeoip: {header: CF-IPCountry}\n"+
		"network: {country_header: x-country, true_client_ip: true, pseudo_ipv4: overwrite}\n")
	hdr := map[string]string{"X-Forwarded-For": "2001:db8:1:2::5", "CF-IPCountry": "at",
		"X_Country": "ZZ", "X-Country": "ZZ", "True-Client-IP": "198.51.100.1", "X-Tempeh-Client-IPv6": "2001:db8::666"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	if resp, ev := h.get("/", hdr); resp.StatusCode != 200 {
		t.Fatalf("%d %+v", resp.StatusCode, ev.Decision)
	}
	_, pseudo, _ := pseudoIPv4("2001:db8:1:2::5")
	p := pseudo.String()
	got := h.lastHdr
	if got.Get("X-Country") != "AT" || got.Get("X_country") != "" || len(got.Values("X-Country")) != 1 {
		t.Errorf("country: %q, %q", got.Values("X-Country"), got.Get("X_country"))
	}
	if got.Get("X-Real-Ip") != p || got.Get("True-Client-Ip") != p || got.Get("X-Tempeh-Client-Ipv6") != "2001:db8:1:2::5" {
		t.Errorf("X-Real-IP %q, True-Client-IP %q, X-Tempeh-Client-IPv6 %q, want %s",
			got.Get("X-Real-Ip"), got.Get("True-Client-Ip"), got.Get("X-Tempeh-Client-Ipv6"), p)
	}
	if xff := got.Get("X-Forwarded-For"); xff != p+", 127.0.0.1" {
		t.Errorf("X-Forwarded-For %q", xff)
	}
}

// add only adds the pseudo IPv4, and an IPv4 client gets none; a country
// none knows is XX; True-Client-IP is sent only where asked. A host's
// entry changes what it names.
func TestTellUpstreamAdd(t *testing.T) {
	h := newHarness(t, "network: {country_header: X-Tempeh-Country, pseudo_ipv4: add, hosts: {\"127.0.0.1\": {true_client_ip: true}}}\n")
	hdr := map[string]string{"X-Tempeh-Pseudo-IPv4": "240.0.0.1", "X-Tempeh-Country": "ZZ"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	if resp, ev := h.get("/", hdr); resp.StatusCode != 200 {
		t.Fatalf("%d %+v", resp.StatusCode, ev.Decision)
	}
	got := h.lastHdr
	if got.Get("X-Tempeh-Pseudo-Ipv4") != "" || got.Get("X-Tempeh-Country") != "XX" ||
		got.Get("True-Client-Ip") != "127.0.0.1" || got.Get("X-Real-Ip") != "127.0.0.1" {
		t.Errorf("headers: %v", got)
	}

	h = newHarness(t, "trusted_proxies: [127.0.0.1]\nnetwork: {pseudo_ipv4: add}\n")
	hdr = map[string]string{"X-Forwarded-For": "2001:db8:1:2::5"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	h.get("/", hdr)
	_, pseudo, _ := pseudoIPv4("2001:db8:1:2::5")
	if got := h.lastHdr; got.Get("X-Tempeh-Pseudo-Ipv4") != pseudo.String() || got.Get("X-Real-Ip") != "2001:db8:1:2::5" ||
		got.Get("True-Client-Ip") != "" || got.Get("X-Tempeh-Client-Ipv6") != "" {
		t.Errorf("add: %v", got)
	}
}

func TestPseudoIPv4(t *testing.T) {
	_, a, ok := pseudoIPv4("2001:db8:1:2::5")
	_, b, _ := pseudoIPv4("2001:db8:1:2:ffff::1") // the same /64
	_, c, _ := pseudoIPv4("2001:db8:1:3::5")
	if !ok || a != b || a == c || !netip.MustParsePrefix("240.0.0.0/4").Contains(a) || a == netip.MustParseAddr("255.255.255.255") {
		t.Errorf("%s %s %s", a, b, c)
	}
	for _, ip := range []string{"192.0.2.1", "::ffff:192.0.2.1", "not an address", ""} {
		if _, _, ok := pseudoIPv4(ip); ok {
			t.Errorf("%q: a pseudo IPv4", ip)
		}
	}
	if _, z, _ := pseudoIPv4("fe80::1%eth0"); z != func() netip.Addr { _, p, _ := pseudoIPv4("fe80::2"); return p }() {
		t.Error("a zone changed the pseudo IPv4")
	}
	addr, p, _ := pseudoIPv4("2001:db8:1:2::5")
	for in, want := range map[string]string{
		"2001:db8:1:2::5":                      p.String(),
		"2001:db8:1:2::5, 127.0.0.1":           p.String() + ", 127.0.0.1",
		"198.51.100.7, 2001:DB8:1:2:0::5, ::1": "198.51.100.7, " + p.String() + ", ::1",
		"2001:db8:1:2::6, garbage":             "2001:db8:1:2::6, garbage",
		"":                                     "",
	} {
		if got := replaceAddr(in, addr, p); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if strings.Contains(p.String(), ":") {
		t.Error("not IPv4")
	}
}

// A country header one host's entry names is taken out on every host: an
// app behind another may read it too.
func TestCountryHeaderDroppedEverywhere(t *testing.T) {
	h := newHarness(t, "network: {hosts: {good.example.com: {country_header: X-Country}}}\n")
	hdr := map[string]string{"X-Country": "US", "X_Country": "US", "X-Other": "kept"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	h.get("/", hdr) // to 127.0.0.1, which names no country header
	if got := h.lastHdr; got.Get("X-Country") != "" || got.Get("X_country") != "" || got.Get("X-Other") != "kept" {
		t.Errorf("headers: %v", got)
	}
}

// overwrite puts the pseudo IPv4 where a trusted proxy named the client
// too; CF-Connecting-IPv6 keeps the address, as its name says.
func TestTellUpstreamOverwriteProxyHeaders(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nnetwork: {pseudo_ipv4: overwrite}\n")
	ip := "2001:db8:1:2::5"
	hdr := map[string]string{"X-Forwarded-For": ip, "CF-Connecting-IP": ip, "True-Client-IP": ip, "X-Client-IP": ip,
		"Fastly-Client-IP": ip, "CF-Connecting-IPv6": ip}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	h.get("/", hdr)
	_, pseudo, _ := pseudoIPv4(ip)
	got := h.lastHdr
	for _, k := range []string{"Cf-Connecting-Ip", "True-Client-Ip", "X-Client-Ip", "Fastly-Client-Ip", "X-Real-Ip"} {
		if got.Get(k) != pseudo.String() {
			t.Errorf("%s: %q", k, got.Get(k))
		}
	}
	if got.Get("Cf-Connecting-Ipv6") != ip {
		t.Errorf("CF-Connecting-IPv6: %q", got.Get("Cf-Connecting-Ipv6"))
	}
}
