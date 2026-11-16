package netguard

import (
	"errors"
	"net/netip"
	"testing"
)

func TestRefused(t *testing.T) {
	for s, refused := range map[string]bool{
		"127.0.0.1": true, "::1": true, "::ffff:127.0.0.1": true, // tempeh itself
		"169.254.169.254": true, "fe80::1": true, "fd00:ec2::254": true, "100.100.100.200": true, // metadata
		"0.0.0.0": true, "224.0.0.1": true,
		"10.0.0.11": false, "192.168.1.5": false, "203.0.113.7": false, "2001:db8::1": false, // hosts tempeh may reach
	} {
		if got := Refused(netip.MustParseAddr(s)) != ""; got != refused {
			t.Errorf("%s: refused %v, want %v", s, got, refused)
		}
	}
}

func TestControl(t *testing.T) {
	var re *RefusedError
	if err := Control("tcp", "169.254.169.254:80", nil); !errors.As(err, &re) || re.Why == "" {
		t.Errorf("metadata: %v", err)
	}
	if err := Control("tcp", "[2001:db8::1]:443", nil); err != nil {
		t.Errorf("a host: %v", err)
	}
	if err := Control("tcp", "not an address", nil); err == nil {
		t.Error("an address that does not parse passed")
	}
	// An Apprise server may sit on the same host; the metadata never may.
	if err := MetadataControl("tcp", "127.0.0.1:8000", nil); err != nil {
		t.Errorf("loopback for an Apprise server: %v", err)
	}
	if err := MetadataControl("tcp", "[fd00:ec2::254]:80", nil); !errors.As(err, &re) {
		t.Errorf("metadata for an Apprise server: %v", err)
	}
}
