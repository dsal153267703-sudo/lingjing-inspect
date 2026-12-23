//go:build linux

package procutil

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func trustedSystemBinaryDir(dir string) bool {
	switch dir {
	case "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin":
		return true
	default:
		return false
	}
}

func rootOwnedNonWritableChain(path string) bool {
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return false
		}
		// A symlink reports mode 0777 on Linux; its parent ownership and
		// resolved destination are checked independently below.
		if info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm()&0022 != 0 {
			return false
		}
		if current == "/" {
			return true
		}
		parent := filepath.Dir(current)
		if parent == current {
			return false
		}
	}
}

// TrustedVersionBinary permits executing only root-owned, non-group/world-
// writable ELF files in a fixed set of system binary directories. A custom
// app's executable, a PATH hit, a script, or a symlink into /tmp fails closed.
func TrustedVersionBinary(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !trustedSystemBinaryDir(filepath.Dir(path)) {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !trustedSystemBinaryDir(filepath.Dir(resolved)) ||
		!rootOwnedNonWritableChain(path) || !rootOwnedNonWritableChain(resolved) {
		return false
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return false
	}
	f, err := os.Open(resolved)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [4]byte
	_, err = io.ReadFull(f, magic[:])
	return err == nil && magic == [4]byte{0x7f, 'E', 'L', 'F'}
}

// TrustedVersionEnvironment prevents lower-privilege LD_PRELOAD/LD_LIBRARY_PATH,
// plugin and language runtime settings from affecting a privileged version probe.
func TrustedVersionEnvironment() []string {
	return []string{
		"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "HOME=/", "TERM=dumb",
		"NO_COLOR=1", "DEBIAN_FRONTEND=noninteractive", "PYTHONNOUSERSITE=1",
		"PIP_CONFIG_FILE=/dev/null",
	}
}

func TrustedVersionWorkDir() string { return "/" }
