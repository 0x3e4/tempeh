package config

import (
	"slices"
	"strings"
	"testing"
)

// network.grpc holds for every host, and network.hosts changes it for a
// host or *.domain, the closest name deciding.
func TestNetworkFor(t *testing.T) {
	c, err := loadYAML(t, "network:\n  grpc: true\n  hosts:\n    \"*.example.com\": {grpc: false}\n    API.example.com: {grpc: true}\n    other.example.org: {}\n")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"api.example.com":   true,  // its own name, over *.example.com
		"www.example.com":   false, // *.example.com
		"example.com":       true,  // not under *.example.com: every host's
		"other.example.org": true,  // named, but not grpc: every host's
		"shop.example.net":  true,
	} {
		if got := c.NetworkFor(host).GRPC; got != want {
			t.Errorf("%s: grpc %v, want %v", host, got, want)
		}
	}
	c, _ = loadYAML(t, "network:\n  hosts:\n    grpc.example.com: {grpc: true}\n")
	if !c.NetworkFor("grpc.example.com").GRPC || c.NetworkFor("www.example.com").GRPC {
		t.Error("off unless a host's entry turns it on")
	}
	c, _ = loadYAML(t, "")
	if c.NetworkFor("www.example.com").GRPC {
		t.Error("gRPC is off by default")
	}
	for in, want := range map[string]string{
		"network: {hosts: {\"a b\": {grpc: true}}}":                "not a host name",
		"network: {hosts: {\"*\": {grpc: true}}}":                  "not a host name",
		"network: {hosts: {a.example.com: {grpc: true, nope: 1}}}": "nope",
		"network: {hosts: {a.example.com: {}, A.example.com: {}}}": "name the same host",
		"network: {grpc: yes-please}":                              "bool",
	} {
		if _, err := loadYAML(t, in+"\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
}

// What network tells the upstream: a country header by a name of its own,
// True-Client-IP and the pseudo IPv4, for every host or one.
func TestNetworkHeaders(t *testing.T) {
	c, err := loadYAML(t, "network:\n  country_header: cf-ipcountry\n  pseudo_ipv4: add\n  hosts:\n    api.example.com: {country_header: \"\", true_client_ip: true, pseudo_ipv4: overwrite}\n")
	if err != nil {
		t.Fatal(err)
	}
	if n := c.NetworkFor("www.example.com"); n.CountryHeader != "Cf-Ipcountry" || n.TrueClientIP || n.PseudoIPv4 != "add" {
		t.Errorf("every host: %+v", n)
	}
	if n := c.NetworkFor("api.example.com"); n.CountryHeader != "" || !n.TrueClientIP || n.PseudoIPv4 != "overwrite" {
		t.Errorf("api: %+v", n)
	}
	if got := c.CountryHeaders(); len(got) != 1 || got[0] != "Cf-Ipcountry" {
		t.Errorf("country headers %q", got)
	}
	c, _ = loadYAML(t, "network: {country_header: X-Country, hosts: {a.example.com: {country_header: x-country}, b.example.com: {country_header: X-Land}}}\n")
	if got := c.CountryHeaders(); len(got) != 2 || !slices.Contains(got, "X-Country") || !slices.Contains(got, "X-Land") {
		t.Errorf("country headers %q", got)
	}
	c, _ = loadYAML(t, "")
	if n := c.NetworkFor("www.example.com"); n.CountryHeader != "" || n.TrueClientIP || n.PseudoIPv4 != "off" {
		t.Errorf("default: %+v", n)
	}
	for in, want := range map[string]string{
		"network: {pseudo_ipv4: yes}":                                   "not off, add or overwrite",
		"network: {hosts: {a.example.com: {pseudo_ipv4: on}}}":          "not off, add or overwrite",
		"network: {country_header: \"X Country\"}":                      "not a header name",
		"network: {country_header: X_Country}":                          "not a header name",
		"network: {country_header: -X-Country}":                         "not a header name",
		"network: {country_header: x-real-ip}":                          "something else",
		"network: {country_header: X-Forwarded-Country}":                "something else",
		"network: {country_header: x-tempeh-score}":                     "something else",
		"network: {country_header: Content-Language}":                   "something else",
		"network: {hosts: {a.example.com: {country_header: host}}}":     "something else",
		"network: {country_header: CF-Connecting-IP}":                   "something else",
		"network: {country_header: x-original-url}":                     "something else",
		"network: {country_header: Remote-User}":                        "something else",
		"network: {country_header: X-Auth-Request-User}":                "something else",
		"network: {country_header: Cf-Access-Authenticated-User-Email}": "something else",
		"network: {country_header: " + strings.Repeat("x", 65) + "}":    "not a header name",
	} {
		if _, err := loadYAML(t, in+"\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
	if _, err := loadYAML(t, "network: {country_header: X-Tempeh-Country}\n"); err != nil {
		t.Errorf("X-Tempeh-Country: %v", err)
	}
}

// The network block as deploy/tempeh.yaml ships it: everything off.
func TestNetworkShipped(t *testing.T) {
	c, err := loadYAML(t, "network:\n  grpc: false\n  country_header: \"\"\n  true_client_ip: false\n  pseudo_ipv4: off\n  method_override: drop\n  hosts: {}\n")
	if err != nil {
		t.Fatal(err)
	}
	if n := c.NetworkFor("www.example.com"); n != (Network{PseudoIPv4: "off", MethodOverride: "drop"}) {
		t.Errorf("%+v", n)
	}
}

// method_override drops the override headers unless a host keeps them.
func TestNetworkMethodOverride(t *testing.T) {
	c, _ := loadYAML(t, "")
	if got := c.NetworkFor("www.example.com").MethodOverride; got != "drop" {
		t.Errorf("default %q, want drop", got)
	}
	c, err := loadYAML(t, "network:\n  method_override: keep\n  hosts:\n    \"*.example.com\": {method_override: drop}\n    api.example.com: {method_override: keep}\n")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"api.example.com": "keep",
		"www.example.com": "drop",
		"example.org":     "keep",
	} {
		if got := c.NetworkFor(host).MethodOverride; got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
	for _, in := range []string{"network: {method_override: allow}", "network: {hosts: {a.example.com: {method_override: \"\"}}}"} {
		if _, err := loadYAML(t, in+"\n"); err == nil || !strings.Contains(err.Error(), "not drop or keep") {
			t.Errorf("%s: %v", in, err)
		}
	}
}
