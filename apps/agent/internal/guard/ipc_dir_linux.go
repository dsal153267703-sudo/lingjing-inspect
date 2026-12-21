//go:build linux

package guard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// prepareAgentRuntime is called by the root Guard before starting its
// non-root child. systemd removes RuntimeDirectory on service stop, so an
// installer-created control subdirectory alone cannot survive a reboot.
func prepareAgentRuntime(agentUID, agentGID uint32) error {
	if os.Geteuid() != 0 || agentUID == 0 || agentGID == 0 {
		return errors.New("Agent runtime requires root Guard and a dedicated non-root UID/GID")
	}
	base := "/run/sentinel-agent"
	if err := os.MkdirAll(base, 0o755); err != nil {
		return err
	}
	for _, dir := range []string{"/run", base} {
		if err := verifyGuardRuntimeParent(dir); err != nil {
			return err
		}
	}
	return prepareAgentControlDirectory(filepath.Join(base, "control"), agentUID, agentGID)
}

func prepareAgentControlDirectory(dir string, agentUID, agentGID uint32) error {
	if os.Geteuid() != 0 || agentUID == 0 || agentGID == 0 || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("invalid dedicated Agent runtime directory")
	}
	if err := os.Mkdir(dir, 0o700); err == nil {
		if err := os.Chown(dir, int(agentUID), int(agentGID)); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o710); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	stat, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || !stat.IsDir() || owner.Uid != agentUID || owner.Gid != agentGID || stat.Mode().Perm() != 0o710 {
		return fmt.Errorf("Agent control directory must be Agent-owned 0710: %s", dir)
	}
	return nil
}

// Guard owns the directory but permits path traversal to its dedicated Agent
// child. The socket itself is Agent-owned 0600, so the Agent can connect but
// cannot list, create or replace entries in the Guard-owned directory.
func prepareGuardDirectory(address string) error {
	if os.Geteuid() != 0 || !filepath.IsAbs(address) || filepath.Clean(address) != address {
		return errors.New("guard IPC requires root and an absolute canonical address")
	}
	defaultAddress := filepath.Clean(Address(""))
	if address == defaultAddress {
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
	if address == defaultAddress {
		if err := os.MkdirAll(dir, 0o711); err != nil {
			return err
		}
	}
	stat, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || !stat.IsDir() || owner.Uid != 0 || stat.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("guard IPC parent must be a root-owned non-writable directory: %s", dir)
	}
	if address == defaultAddress && stat.Mode().Perm() != 0o711 {
		// A legacy 0700 Guard directory can be made traversable only after
		// confirming it is the exact root-owned default, not a symlink or a
		// group-writable path controlled by another account.
		if err := os.Chmod(dir, 0o711); err != nil {
			return err
		}
	} else if stat.Mode().Perm() != 0o711 {
		return fmt.Errorf("guard IPC parent must have mode 0711: %s", dir)
	}
	stat, err = os.Lstat(dir)
	if err != nil {
		return err
	}
	if !stat.IsDir() || stat.Mode().Perm() != 0o711 {
		return fmt.Errorf("guard IPC parent permission verification failed: %s", dir)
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
