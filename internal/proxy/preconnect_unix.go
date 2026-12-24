//go:build linux || darwin

package proxy

import (
	"net"

	"golang.org/x/sys/unix"
)

const canPreconnect = true

// A TLS server should not speak first. EOF, an error, or unexpected data
// means we must discard the socket before handing it to a client.
func preconnectHealthy(c net.Conn) bool {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return false
	}
	var idle bool
	err = raw.Control(func(fd uintptr) {
		var b [1]byte
		_, _, err := unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
		idle = err == unix.EAGAIN || err == unix.EWOULDBLOCK
	})
	return err == nil && idle
}
