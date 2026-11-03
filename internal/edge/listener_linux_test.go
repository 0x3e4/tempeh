//go:build linux

package edge

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// protocol is the protocol of a listening socket: IPPROTO_TCP, or
// IPPROTO_MPTCP (262) for Multipath TCP.
func protocol(t *testing.T, ln net.Listener) int {
	t.Helper()
	rc, err := ln.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	proto := -1
	rc.Control(func(fd uintptr) { proto, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL) })
	return proto
}

// tempeh never listens with Multipath TCP, though Go would where the kernel
// has it (CVE-2026-98432 was reached through an MPTCP listener).
func TestListenersAreNotMPTCP(t *testing.T) {
	for name, listen := range map[string]func(string) (net.Listener, error){"edge": listenTCP, "admin and dashboard": ListenTCP} {
		ln, err := listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if p := protocol(t, ln); p != unix.IPPROTO_TCP {
			t.Errorf("%s listens with protocol %d, not TCP (%d)", name, p, unix.IPPROTO_TCP)
		}
		ln.Close()
	}
	// The check sees MPTCP where the kernel has it, or it proves nothing.
	lc := net.ListenConfig{}
	lc.SetMultipathTCP(true)
	if ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0"); err == nil {
		if p := protocol(t, ln); p != unix.IPPROTO_MPTCP {
			t.Logf("this kernel has no MPTCP (an MPTCP listener is protocol %d): the check above proves nothing here", p)
		}
		ln.Close()
	}
}
