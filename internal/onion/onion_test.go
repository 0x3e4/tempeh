package onion

import (
	"net/netip"
	"strings"
	"testing"
)

func TestCircuit(t *testing.T) {
	for addr, want := range map[string]bool{
		"fc00:dead:beef:4dad::1:6":         true, // tor's own test: circuit 0x10006
		"fc00:dead:beef:4dad::ffff:ffff":   true,
		"fc00:dead:beef:4dad::":            true,
		"fc00:dead:beef:4dad:0:1:0:0":      false, // outside the /96
		"fc00:dead:beef:4dad:ffff::ffff:1": false,
		"fd00:dead:beef:4dad::1":           false,
		"2001:db8::1":                      false,
		"203.0.113.7":                      false,
		"::ffff:203.0.113.7":               false,
	} {
		if got := Circuit(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Circuit(%s) = %v", addr, got)
		}
	}
}

// A circuit is its own client; everyone else is grouped as asked.
func TestPrefix(t *testing.T) {
	for _, c := range []struct {
		addr string
		bits int
		want string
	}{
		{"fc00:dead:beef:4dad::1:6", 64, "fc00:dead:beef:4dad::1:6/128"},
		{"fc00:dead:beef:4dad::1:6", 48, "fc00:dead:beef:4dad::1:6/128"},
		{"2001:db8:1:2:3:4:5:6", 64, "2001:db8:1:2::/64"},
		{"::ffff:203.0.113.7", 24, "203.0.113.0/24"},
		{"::ffff:203.0.113.7", 64, "203.0.113.7/32"},
	} {
		if got := Prefix(netip.MustParseAddr(c.addr), c.bits).String(); got != c.want {
			t.Errorf("Prefix(%s, %d) = %s, want %s", c.addr, c.bits, got, c.want)
		}
	}
}

// Only ranges that hold circuits alone are no business of the kernel.
func TestWithin(t *testing.T) {
	for p, want := range map[string]bool{
		"fc00:dead:beef:4dad::1:6/128": true,
		"fc00:dead:beef:4dad::/96":     true,
		"fc00:dead:beef:4dad::/64":     false, // more than the circuits
		"fc00::/7":                     false,
		"2001:db8::/64":                false,
	} {
		if got := Within(netip.MustParsePrefix(p)); got != want {
			t.Errorf("Within(%s) = %v", p, got)
		}
	}
}

// An onion service's name: v3 only, a scheme at most, nothing after it.
func TestLocation(t *testing.T) {
	v3 := "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd" // 56 letters
	for in, want := range map[string]string{
		v3 + ".onion":                               "http://" + v3 + ".onion",
		"  " + v3 + ".ONION  ":                      "http://" + v3 + ".onion",
		"http://" + v3 + ".onion":                   "http://" + v3 + ".onion",
		"https://" + v3 + ".onion/":                 "https://" + v3 + ".onion",
		"www." + v3 + ".onion":                      "http://www." + v3 + ".onion",
		"shop-1." + v3 + ".onion":                   "http://shop-1." + v3 + ".onion",
		v3[:16] + ".onion":                          "", // v2, gone since 2021
		v3 + "a.onion":                              "", // 57 letters
		strings.Replace(v3, "p", "1", 1) + ".onion": "", // 1 is no base32 digit
		v3 + ".onion/path":                          "",
		v3 + ".onion:8080":                          "",
		"ftp://" + v3 + ".onion":                    "",
		v3:                                          "",
		"-a." + v3 + ".onion":                       "",
		".." + v3 + ".onion":                        "",
		"example.com":                               "",
		"http://" + v3 + ".onion?x=1":               "",
		"http://" + v3 + ".onion\r\nX-A: b":         "",
	} {
		got, ok := Location(in)
		if want == "" && ok || want != "" && (!ok || got != want) {
			t.Errorf("Location(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
}
