//go:build !windows

package executor

import (
	"context"
	"errors"
)

func listWindowsProcesses(_ context.Context) ([]byte, error) {
	return nil, errors.New("Windows process probe unavailable on this platform")
}
