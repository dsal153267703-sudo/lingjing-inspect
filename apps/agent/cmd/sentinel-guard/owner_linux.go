//go:build linux

package main

import (
	"errors"
	"os"
	"syscall"
)

func validateAgentConfigOwner(configPath, keyPath string, uid uint32) error {
	for _, path := range []string{configPath, keyPath} {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || stat.Uid != uid {
			return errors.New("Agent config/key must be owned by the dedicated non-root Agent UID and mode 0600")
		}
	}
	return nil
}
