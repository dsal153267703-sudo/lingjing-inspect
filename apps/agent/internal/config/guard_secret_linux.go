//go:build linux

package config

import (
	"errors"
	"os"
	"syscall"
)

func checkGuardSecretPermissions(_ string, info os.FileInfo) error {
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || info.Mode().Perm() != 0o600 {
		return errors.New("guard secret must be root-owned and 0600")
	}
	return nil
}
