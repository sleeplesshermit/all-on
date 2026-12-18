package main

import "syscall"

// reuseControl sets SO_REUSEADDR on outgoing dial sockets, easing
// Windows ephemeral-port/TIME_WAIT exhaustion when many connections
// churn to the same local SOCKS port.
func reuseControl(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		const solSocket = 0xffff
		const soReuseAddr = 0x0004
		syscall.SetsockoptInt(syscall.Handle(fd), solSocket, soReuseAddr, 1)
	})
}
