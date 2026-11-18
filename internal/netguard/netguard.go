// Package netguard says which addresses tempeh does not connect to on
// someone's say-so: what an admin sets on the dashboard (a route, an address
// list) may reach the hosts tempeh can reach, but not the instance metadata
// and the credentials it hands out, nor tempeh itself.
package netguard

import (
	"net"
	"net/netip"
	"syscall"
)

// Cloud metadata addresses outside the link-local ranges: AWS's IPv6 one and
// Alibaba Cloud's.
var (
	awsMetadataV6     = netip.MustParseAddr("fd00:ec2::254")
	alibabaMetadataV4 = netip.MustParseAddr("100.100.100.200")
)

// Refused says why tempeh may not connect to ip for something set at
// runtime, or "" if it may. In a container loopback is tempeh itself, with
// its admin API and dashboard.
func Refused(ip netip.Addr) string {
	if ip.Unmap().IsLoopback() {
		return "loopback (tempeh itself: its admin API and dashboard)"
	}
	return Metadata(ip)
}

// Metadata is Refused without loopback, for what may well sit on the same
// host (an Apprise server): it refuses the cloud's instance metadata, which
// hands out credentials, and what is no host at all.
func Metadata(ip netip.Addr) string {
	ip = ip.Unmap()
	switch {
	case ip.IsLinkLocalUnicast() || ip == awsMetadataV6 || ip == alibabaMetadataV4:
		return "link-local or cloud metadata"
	case !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast():
		return "not the address of a host"
	}
	return ""
}

// Control is a net.Dialer Control that refuses what Refused refuses, after
// the name was resolved: a name that later resolves to something else (DNS
// rebinding) is caught too.
func Control(network, address string, c syscall.RawConn) error { return control(Refused, address) }

// MetadataControl is Control for Metadata.
func MetadataControl(network, address string, c syscall.RawConn) error {
	return control(Metadata, address)
}

func control(refused func(netip.Addr) string, address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if why := refused(ip); why != "" {
		return &RefusedError{Addr: ip, Why: why}
	}
	return nil
}

// RefusedError is a connection Control refused.
type RefusedError struct {
	Addr netip.Addr
	Why  string
}

func (e *RefusedError) Error() string {
	return "refused to connect to " + e.Addr.String() + ": " + e.Why
}

// Shared and special ranges that are no host on the internet, beyond what
// netip's own predicates know: carrier-grade NAT, the IETF's protocol
// assignments, benchmarking, the documentation ranges, NAT64 and 6to4
// (which embed an address of any kind), Teredo, and ORCHID.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),           // IPv4-compatible, deprecated: ::127.0.0.1
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated (SIIT)
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// Public says why ip is not a host on the public internet, or "" if it
// is: for addresses a stranger names (a client's metadata document), which
// may reach nothing of the network tempeh runs in.
func Public(ip netip.Addr) string {
	ip = ip.Unmap()
	if why := Refused(ip); why != "" {
		return why
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "a private or non-unicast address"
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return "a shared or special-purpose address (" + p.String() + ")"
		}
	}
	return ""
}

// PublicControl is Control for Public.
func PublicControl(network, address string, c syscall.RawConn) error {
	return control(Public, address)
}
