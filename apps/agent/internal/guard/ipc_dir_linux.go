//go:build linux

package guard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// The guard socket lives below a root-private 0700 directory, separate from
// the desktop-control socket whose parent must be traversable by its user.
// An explicitly configured socket in a shared directory is rejected rather
// than changing permissions on that directory and breaking the desktop UI.
func prepareGuardDirectory(address string) error {
	if !filepath.IsAbs(address) {
		return errors.New("guard IPC address must be absolute")
	}
	if filepath.Clean(address) == filepath.Clean(Address("")) {
		// Create the common runtime parent as traversable, not world-writable.
		// A pre-existing parent is left unchanged; only the guard subdir is
		// required to be owner-private below.
		base := filepath.Dir(filepath.Dir(address))
		if err := os.MkdirAll(base, 0o755); err != nil {
			return err
		}
		if err := verifyGuardRuntimeParent(base); err != nil {
			return err
		}
	}
	dir := filepath.Dir(address)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	stat, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || !stat.IsDir() || stat.Mode().Perm() != 0o700 || owner.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("guard IPC parent must be an owner-private 0700 directory: %s", dir)
	}
	return nil
}

func verifyGuardRuntimeParent(path string) error {
	stat, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || !stat.IsDir() || owner.Uid != uint32(os.Geteuid()) || stat.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("guard runtime parent must be service-owned and non-writable to other users: %s", path)
	}
	return nil
}
