//go:build linux && !386

package edge

import (
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// listenControl asks the kernel to keep each client's SYN (TCP_SAVE_SYN,
// Linux 4.2), for the TCP fingerprint. Where it can't, there is none.
func listenControl(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1)
	})
}

// savedSYN returns the IP and TCP headers of the connection's SYN, once.
func savedSYN(c *net.TCPConn) []byte {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	var out []byte
	_ = rc.Control(func(fd uintptr) {
		buf := make([]byte, 512)
		n := uint32(len(buf))
		// x/sys has no getter for binary option values.
		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, unix.TCP_SAVED_SYN,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)
		if e == 0 && int(n) <= len(buf) {
			out = buf[:n]
		}
	})
	return out
}

// kernelRTT is the kernel's smoothed round-trip time of the connection.
func kernelRTT(c *net.TCPConn) time.Duration {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	var rtt time.Duration
	_ = rc.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			rtt = time.Duration(info.Rtt) * time.Microsecond
		}
	})
	return rtt
}

// udpControl lets every worker bind the HTTP/3 port (SO_REUSEPORT): the
// kernel spreads the clients over them, so a rolling update keeps HTTP/3
// up, and client addresses stay real.
func udpControl(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	})
	if err != nil {
		return err
	}
	return serr
}
