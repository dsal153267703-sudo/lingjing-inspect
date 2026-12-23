//go:build !linux && !windows

package executor

import (
	"errors"
	"os"
)

func openedFileFinalPath(_ *os.File) (string, error) {
	return "", errors.New("read-only file command unsupported on this platform")
}
