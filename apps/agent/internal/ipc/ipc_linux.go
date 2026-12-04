//go:build linux

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type peerListener struct {
	*net.UnixListener
	allowedUID uint32
}

func DefaultAddress() string { return "/run/sentinel-agent/control.sock" }

// ReclaimStaleSocket is called only by a service process before Listen. A
// SIGKILL leaves a Unix socket pathname behind; Listen itself deliberately
// never unlinks occupied names. Every directory in the path must be trusted;
// checking only the direct parent would allow an attacker to swap an ancestor.
func ReclaimStaleSocket(address string, allowedUID uint32) error {
	if err := verifyTrustedSocketPath(address); err != nil {
		return err
	}
	previous, err := os.Lstat(address)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := verifyReclaimableSocket(previous, allowedUID); err != nil {
		return err
	}
	connection, err := net.DialTimeout("unix", address, 100*time.Millisecond)
	if err == nil {
		_ = connection.Close()
		return errors.New("IPC socket has an active listener")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("cannot prove IPC socket is stale: %w", err)
	}
	current, err := os.Lstat(address)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !os.SameFile(previous, current) {
		return errors.New("IPC socket changed during stale check")
	}
	if err := verifyTrustedSocketPath(address); err != nil {
		return err
	}
	if err := verifyReclaimableSocket(current, allowedUID); err != nil {
		return err
	}
	return os.Remove(address)
}

func verifyTrustedSocketPath(address string) error {
	if !filepath.IsAbs(address) || filepath.Clean(address) != address {
		return errors.New("IPC socket path must be absolute and canonical")
	}
	serviceUID := uint32(os.Geteuid())
	for dir := filepath.Dir(address); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() {
			return fmt.Errorf("IPC socket ancestor is not a real directory: %s", dir)
		}
		// Only the real root-owned sticky /tmp is an exception to the
		// non-writable rule. A root service therefore requires root-owned
		// ancestors throughout; a non-root unit test may own its /tmp child.
		if dir == "/tmp" && owner.Uid == 0 && info.Mode()&os.ModeSticky != 0 {
			// Sticky semantics protect the root/service-owned next component.
		} else if info.Mode().Perm()&0o022 != 0 ||
			(owner.Uid != 0 && !(serviceUID != 0 && owner.Uid == serviceUID && strings.HasPrefix(dir, "/tmp/"))) {
			return fmt.Errorf("IPC socket ancestor is writable or not service-owned: %s", dir)
		}
		if dir == "/" {
			return nil
		}
	}
}

func verifyReclaimableSocket(info os.FileInfo, allowedUID uint32) error {
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSocket == 0 {
		return errors.New("IPC path is not an expected private Unix socket")
	}
	// ListenUnix binds before Chown/Chmod; SIGKILL in that short interval
	// leaves a root-owned provisional socket (usually 0755). It is safe to
	// reclaim only after the trusted path and ECONNREFUSED/inode checks above.
	if owner.Uid == 0 || (owner.Uid == allowedUID && info.Mode().Perm() == 0o600) {
		return nil
	}
	return errors.New("IPC socket has an unexpected owner or mode")
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		var uid uint32
		var pid int32
		var checked bool
		raw, err := conn.SyscallConn()
		if err == nil {
			err = raw.Control(func(fd uintptr) {
				cred, sockErr := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
				if sockErr == nil {
					uid, pid, checked = cred.Uid, cred.Pid, true
				}
			})
		}
		if err == nil && checked && uid == l.allowedUID && pid > 0 {
			return conn, nil
		}
		_ = conn.Close()
	}
}

// PeerPID returns the authenticated local process ID from Linux SO_PEERCRED.
func PeerPID(conn net.Conn) (int, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("peer is not a Unix-domain connection")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid int32
	var lookupErr error
	err = raw.Control(func(fd uintptr) {
		var cred *unix.Ucred
		cred, lookupErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if lookupErr == nil {
			pid = cred.Pid
		}
	})
	if err != nil {
		return 0, err
	}
	if lookupErr != nil {
		return 0, lookupErr
	}
	if pid <= 0 {
		return 0, errors.New("invalid local peer PID")
	}
	return int(pid), nil
}

// Listen refuses an occupied pathname instead of unlinking a different
// process's socket. A root service may select one authorized desktop UID:
// ownership of this 0600 socket is transferred to that UID, while SO_PEERCRED
// still rejects every other UID. The caller must choose an address whose
// parent directory the authorized user can traverse. Guard should use a
// separate address with allowedUID=0 and a root-private parent directory.
func Listen(address string, allowedUID uint32) (net.Listener, error) {
	if !filepath.IsAbs(address) {
		return nil, errors.New("IPC socket path must be absolute")
	}
	if _, err := os.Lstat(address); err == nil {
		return nil, errors.New("IPC socket path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	addr, err := net.ResolveUnixAddr("unix", address)
	if err != nil {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, err
	}
	if err = os.Chown(address, int(allowedUID), -1); err != nil {
		_ = ln.Close()
		return nil, err
	}
	if err = os.Chmod(address, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	stat, err := os.Lstat(address)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	meta, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || meta.Uid != allowedUID || stat.Mode().Perm() != 0o600 {
		_ = ln.Close()
		return nil, errors.New("local IPC socket ownership or mode verification failed")
	}
	return &peerListener{UnixListener: ln, allowedUID: allowedUID}, nil
}

func Dial(ctx context.Context, address string) (net.Conn, error) {
	if !filepath.IsAbs(address) {
		return nil, errors.New("IPC socket path must be absolute")
	}
	return (&net.Dialer{}).DialContext(ctx, "unix", address)
}
