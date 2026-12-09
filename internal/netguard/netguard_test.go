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

// Public lets only hosts on the internet through: what a stranger's
// metadata document URL may reach.
// A network is public when every address of it is: its middle too.
func TestPublicPrefix(t *testing.T) {
	for _, s := range []string{"8.8.0.0/16", "8.8.8.0/24", "160.79.0.0/16", "2a00:1450::/32", "2606:4700::/32", "8.8.8.8/32"} {
		if why := PublicPrefix(netip.MustParsePrefix(s)); why != "" {
			t.Errorf("%s refused: %s", s, why)
		}
	}
	for _, s := range []string{
		"198.51.0.0/16", "203.0.0.0/16", "192.0.0.0/16", "198.0.0.0/8", "100.0.0.0/8", "172.0.0.0/8",
		"10.1.0.0/16", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/16", "224.0.0.0/8", "0.0.0.0/0",
		"100.100.0.0/16", "2001:db8::/32", "2001::/16", "fe80::/16", "fd00::/16", "::/16", "64:ff9b::/32",
		"::ffff:8.8.0.0/112", "fd00:ec2::/32",
	} {
		if why := PublicPrefix(netip.MustParsePrefix(s)); why == "" {
			t.Errorf("%s let through", s)
		}
	}
	if why := PublicPrefix(netip.Prefix{}); why == "" {
		t.Error("no network let through")
	}
}

func TestPublic(t *testing.T) {
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "160.79.104.10"} {
		if why := Public(netip.MustParseAddr(s)); why != "" {
			t.Errorf("%s refused: %s", s, why)
		}
	}
	for _, s := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "0.1.2.3", "192.0.0.8", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
		"240.0.0.1", "255.255.255.255", "224.0.0.1", "100.100.100.200",
		"::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "2001:db8::1", "2002:c0a8:101::1",
		"64:ff9b::a00:1", "2001::1", "ff02::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1",
	} {
		if why := Public(netip.MustParseAddr(s)); why == "" {
			t.Errorf("%s let through", s)
		}
	}
	if err := PublicControl("tcp", "10.0.0.1:443", nil); err == nil {
		t.Error("PublicControl let a private address through")
	}
	if err := PublicControl("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("PublicControl: %v", err)
	}
}
