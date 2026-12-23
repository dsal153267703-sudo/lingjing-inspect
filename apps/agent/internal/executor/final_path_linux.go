//go:build linux

package executor

import (
	"os"
	"strconv"
)

// openedFileFinalPath resolves the *opened handle*, not a pathname supplied by
// the manager. A later rename/symlink swap cannot change what this handle reads.
func openedFileFinalPath(file *os.File) (string, error) {
	return os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(file.Fd()), 10))
}
