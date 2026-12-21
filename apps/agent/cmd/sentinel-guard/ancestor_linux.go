//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func validateGuardManifestAncestry(path string) error {
	if filepath.Clean(path) != "/var/lib/sentinel-guard/guard-manifest.json" {
		return errors.New("Guard manifest must use the fixed private Linux location")
	}
	return validateTrustedGuardAncestry(path)
}

func validateGuardAuditAncestry(path string) error {
	if filepath.Clean(path) != "/var/lib/sentinel-guard/guard.wal" {
		return errors.New("Guard audit must use the fixed private Linux location")
	}
	return validateTrustedGuardAncestry(path)
}

func validateTrustedGuardAncestry(path string) error {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return errors.New("Guard manifest has a writable, symlinked or non-root ancestor")
		}
		if dir == "/" {
			return nil
		}
	}
}
