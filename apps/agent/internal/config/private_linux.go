//go:build linux

package config

import (
	"errors"
	"os"
	"syscall"
)

func securePrivateFile(path string) error { return os.Chmod(path, 0600) }

func checkPrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || int(stat.Uid) != os.Geteuid() {
		return errors.New("agent configuration must be owned by its reader and mode 0600")
	}
	return nil
}

func checkGuardReadableConfig(path string, agentUID uint32) error {
	if os.Geteuid() != 0 || agentUID == 0 {
		return errors.New("Guard must be root and Agent UID non-root")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || stat.Uid != agentUID {
		return errors.New("Guard config/key owner does not match dedicated Agent UID")
	}
	return nil
}
