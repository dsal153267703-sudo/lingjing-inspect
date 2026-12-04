//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func platformRun(a *agent) error { return a.run(context.Background()) }

func prepareControlDir(dir string, desktopUID uint32) error {
	if !filepath.IsAbs(dir) {
		return errors.New("control socket path must be absolute")
	}
	mode := os.FileMode(0700)
	if desktopUID != 0 {
		mode = 0755
	}
	if err := os.MkdirAll(dir, mode); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || owner.Uid != 0 {
		return errors.New("control socket directory must be root-owned")
	}
	if err := os.Chmod(dir, mode); err != nil {
		return err
	}
	return nil
}
func currentBootID(fallback string) string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err == nil {
		if boot := strings.TrimSpace(string(data)); boot != "" && len(boot) <= 160 {
			return boot
		}
	}
	return fallback
}
