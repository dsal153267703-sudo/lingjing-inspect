//go:build windows

package procutil

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Windows application binaries are never launched by a privileged version
// probe. The only required executable here is the OS-owned registry reader.
func TrustedVersionBinary(path string) bool {
	root, err := windows.GetWindowsDirectory()
	if err != nil || root == "" || !filepath.IsAbs(path) {
		return false
	}
	trusted := filepath.Join(root, "System32", "reg.exe")
	if !strings.EqualFold(filepath.Clean(path), filepath.Clean(trusted)) {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func TrustedVersionEnvironment() []string {
	root, err := windows.GetWindowsDirectory()
	if err != nil || root == "" {
		return nil
	}
	return []string{
		"SystemRoot=" + root, "WINDIR=" + root,
		"PATH=" + filepath.Join(root, "System32"), "NO_COLOR=1",
	}
}

func TrustedVersionWorkDir() string {
	root, err := windows.GetWindowsDirectory()
	if err != nil {
		return ""
	}
	return filepath.Join(root, "System32")
}
