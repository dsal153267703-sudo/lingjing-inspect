//go:build windows

package guard

import (
	"errors"
	"fmt"
	"os/exec"
)

func describeExit(err error) string {
	if err == nil {
		return "exit_code_0_without_permit"
	}
	var exited *exec.ExitError
	if !errors.As(err, &exited) {
		return "exit_status_unavailable"
	}
	return fmt.Sprintf("exit_code_%d", exited.ExitCode())
}
