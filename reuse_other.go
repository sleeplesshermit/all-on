//go:build !windows

package main

import "syscall"

// reuseControl sets SO_REUSEADDR on outgoing dial sockets.
func reuseControl(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	})
}
