//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// hideWindow prevents sing-box/xray console windows from popping up.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
}
