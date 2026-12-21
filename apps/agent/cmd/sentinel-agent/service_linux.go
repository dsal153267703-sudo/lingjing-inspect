//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"sentinel-inspect/agent/internal/bootid"
)

func platformRun(a *agent) error { return a.run(context.Background()) }

func prepareControlDir(dir string, desktopUID uint32) error {
	if os.Geteuid() == 0 || os.Getegid() == 0 || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("control socket requires a dedicated non-root Agent UID/GID and canonical directory")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || owner.Uid != uint32(os.Geteuid()) ||
		owner.Gid != uint32(os.Getegid()) || info.Mode().Perm() != 0o710 {
		return errors.New("control socket directory must be Agent-owned, group-traversable 0710")
	}
	_ = desktopUID // IPC.Listen keeps the desktop peer UID check.
	return nil
}
func currentBootID() (string, error) { return bootid.Current() }
