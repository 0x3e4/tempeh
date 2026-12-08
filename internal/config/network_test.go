package config

import (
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
