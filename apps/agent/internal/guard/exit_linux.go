//go:build linux

package guard

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"
)

func describeExit(err error) string {
	if err == nil {
		return "exit_code_0_without_permit"
	}
	var exited *exec.ExitError
	if !errors.As(err, &exited) {
		return "exit_status_unavailable"
	}
	if state, ok := exited.Sys().(syscall.WaitStatus); ok && state.Signaled() {
		return "signal_" + state.Signal().String()
	}
	return fmt.Sprintf("exit_code_%d", exited.ExitCode())
}
