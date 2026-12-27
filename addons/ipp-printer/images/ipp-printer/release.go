package main

import (
	"net"
	"syscall"
	"time"
	"unsafe"
)

// sendBuffer and receiveBuffer bound what the kernel keeps for one connection, unsent and
// unread. Both are charged to this container: senders faster than we read would otherwise fill
// its memory with up to megabytes per connection.
const (
	sendBuffer    = 64 << 10
	receiveBuffer = 64 << 10
)

// socket is the TCP connection behind the PROXY wrapper, nil for anything else.
func socket(c net.Conn) *net.TCPConn {
	if p, ok := c.(*proxyConn); ok {
		c = p.Conn
	}
	t, _ := c.(*net.TCPConn)
	return t
}

// unsent is what the other side has not acknowledged yet.
func unsent(c *net.TCPConn) int {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	var queued int32
	raw.Control(func(fd uintptr) {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCOUTQ, uintptr(unsafe.Pointer(&queued))); errno != 0 {
			queued = 0
		}
	})
	return int(queued)
}

// taken waits until the other side has its answers. A connection that does not take them in time
// is set to be reset: after a plain close the kernel would keep them, on this container's account.
func taken(c net.Conn, within time.Duration) bool {
	t := socket(c)
	if t == nil {
		return true
	}
	for end := time.Now().Add(within); unsent(t) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.SetLinger(0)
			return false
		}
	}
	return true
}
