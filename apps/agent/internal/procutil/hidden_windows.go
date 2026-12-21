//go:build windows

// Package procutil configures background agent subprocesses so read-only checks
// never open or flash interactive console windows on Windows hosts.
package procutil

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// ConfigureSilent attaches Stdin=nil (NUL), HideWindow=true, and
// CREATE_NO_WINDOW on Windows so running read-only system probes or supervising
// sentinel-agent never creates a visible console window (cmd/powershell/conhost)
// or steals desktop focus.
func ConfigureSilent(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.Stdin = nil
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NO_WINDOW
}
