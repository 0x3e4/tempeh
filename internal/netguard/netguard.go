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
