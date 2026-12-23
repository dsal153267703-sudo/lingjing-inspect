//go:build windows

package executor

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// openedFileFinalPath asks the kernel for the object held by this handle;
// resolving the original path again would reintroduce a symlink-swap race.
func openedFileFinalPath(file *os.File) (string, error) {
	buffer := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(file.Fd()), &buffer[0], uint32(len(buffer)), 0)
	if err != nil || n == 0 || n >= uint32(len(buffer)) {
		return "", errors.New("unable to resolve opened configuration file")
	}
	path := windows.UTF16ToString(buffer[:n])
	if strings.HasPrefix(path, `\\?\`) {
		path = strings.TrimPrefix(path, `\\?\`)
	}
	return path, nil
}
