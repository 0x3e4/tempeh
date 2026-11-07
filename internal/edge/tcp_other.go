//go:build !linux || 386

package edge

import (
	"net"
	"syscall"
	"time"
)

// The TCP fingerprint and round-trip time need Linux.

func listenControl(network, address string, c syscall.RawConn) error { return nil }

func savedSYN(c *net.TCPConn) []byte { return nil }

func kernelRTT(c *net.TCPConn) time.Duration { return 0 }

// udpControl: without Linux, one worker binds the HTTP/3 port.
func udpControl(network, address string, c syscall.RawConn) error { return nil }
