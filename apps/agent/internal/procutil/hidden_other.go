//go:build !windows

// Package procutil configures background agent subprocesses for non-interactive
// headless execution without attaching to any user terminal on Linux / KylinOS.
package procutil

import (
	"os"
	"os/exec"
	"syscall"
)

// ConfigureSilent detaches background probes into their own session without a
// controlling TTY (Setsid=true), binds Stdin to /dev/null, and sets non-TTY
// environment hints so checks never display terminal UI, prompts, or ANSI output.
func ConfigureSilent(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.Stdin = nil
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	if len(cmd.Env) == 0 {
		cmd.Env = append(os.Environ(), "TERM=dumb", "NO_COLOR=1", "DEBIAN_FRONTEND=noninteractive")
	} else {
		cmd.Env = append(cmd.Env, "TERM=dumb", "NO_COLOR=1")
	}
}
