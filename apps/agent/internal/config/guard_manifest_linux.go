//go:build linux

package config

import (
	"errors"
	"os"
	"syscall"
)

func checkGuardPrivateDir(_ string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || os.Geteuid() != 0 || stat.Uid != 0 || info.Mode().Perm() != 0700 {
		return errors.New("Guard trusted manifest directory must be root-owned 0700")
	}
	return nil
}
