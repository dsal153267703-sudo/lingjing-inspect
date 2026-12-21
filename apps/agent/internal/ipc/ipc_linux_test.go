//go:build linux

package ipc

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func exchangeForTest(ctx context.Context, address string, request Request) (Response, error) {
	return Exchange(ctx, address, request)
}

func TestUnixSocketOwnerAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ui.sock")
	listener, err := Listen(path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	stat, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || stat.Mode().Perm() != 0o600 {
		t.Fatalf("socket owner/mode not protected: %v", stat)
	}
}

func TestControlSocketUsesGroupWithoutDroppingPeerUIDCheck(t *testing.T) {
	uid := uint32(os.Geteuid())
	path := filepath.Join(shortSocketDir(t), "control.sock")
	listener, err := Listen(path, uid+1)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("socket owner unavailable")
	}
	if uid == 0 {
		if owner.Uid != uid+1 || info.Mode().Perm() != 0o600 {
			t.Fatalf("root Guard socket is not Agent-owned 0600: %v", info)
		}
		return
	}
	if owner.Uid != uid || owner.Gid != uint32(os.Getegid()) || info.Mode().Perm() != 0o660 {
		t.Fatalf("non-root Agent socket is not Agent:control-group 0660: %v", info)
	}
	if peer, ok := listener.(*peerListener); !ok || peer.allowedUID != uid+1 {
		t.Fatal("desktop UID authentication was widened to group membership")
	}
}

func staleSocket(t *testing.T, path string) {
	t.Helper()
	address, err := net.ResolveUnixAddr("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0o600); err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
}

func shortSocketDir(t *testing.T) string {
	t.Helper()
	// Linux sun_path is limited to 108 bytes. Subtest names in t.TempDir()
	// can exceed that limit before the socket filename is appended.
	dir, err := os.MkdirTemp("", "sentinel-uds-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func TestReclaimStaleSocketAfterAbruptExit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.sock")
	uid := uint32(os.Geteuid())
	if err := ReclaimStaleSocket(path, uid); err != nil {
		t.Fatalf("absent socket should be harmless: %v", err)
	}
	staleSocket(t, path)
	if err := ReclaimStaleSocket(path, uid); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("stale socket not removed: %v", err)
	}
	listener, err := Listen(path, uid)
	if err != nil {
		t.Fatalf("restarted service cannot bind control socket: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("normal listener close left a socket path: %v", err)
	}
}

func TestReclaimStaleSocketAfterProvisionalBind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.sock")
	staleSocket(t, path)
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		// Simulates root ListenUnix being killed before it can chown to the
		// authorized desktop UID and chmod 0600.
		if err := ReclaimStaleSocket(path, 1000); err != nil {
			t.Fatalf("root-owned half-initialized socket not reclaimed: %v", err)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("half-initialized socket still exists: %v", err)
		}
	} else {
		// An Agent-owned provisional socket may be reclaimed only below a
		// trusted non-writable directory and after proving no live listener.
		if err := ReclaimStaleSocket(path, uint32(os.Geteuid())); err != nil {
			t.Fatalf("safe Agent-owned provisional socket was not reclaimed: %v", err)
		}
	}
}

func TestReclaimStaleSocketRefusesActiveListener(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.sock")
	uid := uint32(os.Geteuid())
	listener, err := Listen(path, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	allowedUID := uid
	if uid == 0 {
		// An active root-owned provisional socket is not stale, even before
		// the normal chmod/chown sequence has completed.
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
		allowedUID = 1000
	}
	if err := ReclaimStaleSocket(path, allowedUID); err == nil {
		t.Fatal("removed an active listener")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	connection, err := Dial(ctx, path)
	if err != nil {
		t.Fatalf("active socket no longer accepts connections: %v", err)
	}
	_ = connection.Close()
}

func TestReclaimStaleSocketRejectsWrongTypeOwnerModeAndParent(t *testing.T) {
	t.Run("regular file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "control.sock")
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ReclaimStaleSocket(path, uint32(os.Geteuid())); err == nil {
			t.Fatal("removed a regular file")
		}
		if _, err := os.Lstat(path); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		path := filepath.Join(dir, "control.sock")
		if err := os.WriteFile(target, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if err := ReclaimStaleSocket(path, uint32(os.Geteuid())); err == nil {
			t.Fatal("removed a symlink")
		}
		if _, err := os.Lstat(path); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("wrong owner", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "control.sock")
		staleSocket(t, path)
		owner := uint32(os.Geteuid())
		if owner == 0 {
			owner = 12345
			if err := os.Chown(path, int(owner), -1); err != nil {
				t.Fatal(err)
			}
		}
		if err := ReclaimStaleSocket(path, owner+1); err == nil {
			t.Fatal("removed a socket owned by a different UID")
		}
	})
	t.Run("wrong mode", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "control.sock")
		staleSocket(t, path)
		owner := uint32(os.Geteuid())
		if owner == 0 {
			owner = 12345
			if err := os.Chown(path, int(owner), -1); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ReclaimStaleSocket(path, owner); err == nil {
			t.Fatal("removed a socket with unexpected permissions")
		}
	})
	t.Run("writable parent", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "control.sock")
		staleSocket(t, path)
		if err := os.Chmod(dir, 0o770); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if err := ReclaimStaleSocket(path, uint32(os.Geteuid())); err == nil {
			t.Fatal("removed a socket in a group-writable directory")
		}
	})
	t.Run("writable ancestor", func(t *testing.T) {
		base := shortSocketDir(t)
		unsafe := filepath.Join(base, "writable")
		safe := filepath.Join(unsafe, "safe")
		if err := os.MkdirAll(safe, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(safe, "control.sock")
		staleSocket(t, path)
		if err := os.Chmod(unsafe, 0o770); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unsafe, 0o700) })
		if err := ReclaimStaleSocket(path, uint32(os.Geteuid())); err == nil {
			t.Fatal("removed a socket below a group-writable ancestor")
		}
	})
	t.Run("symlink ancestor", func(t *testing.T) {
		base := shortSocketDir(t)
		realDir := filepath.Join(base, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "link")
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(link, "control.sock")
		staleSocket(t, path)
		if err := ReclaimStaleSocket(path, uint32(os.Geteuid())); err == nil {
			t.Fatal("removed a socket below a symlink ancestor")
		}
		if _, err := os.Lstat(filepath.Join(realDir, "control.sock")); err != nil {
			t.Fatalf("stale socket unexpectedly removed through symlink: %v", err)
		}
	})
}
