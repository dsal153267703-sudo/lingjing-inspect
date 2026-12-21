//go:build linux

package guard

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestGuardDirectorySeparateFromTraversableDesktopParent(t *testing.T) {
	base := filepath.Join(t.TempDir(), "shared-runtime")
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	address := filepath.Join(base, "guard", "guard.sock")
	if os.Geteuid() != 0 {
		if err := prepareGuardDirectory(address); err == nil {
			t.Fatal("non-root process created a Guard-owned IPC directory")
		}
		return
	}
	if err := prepareGuardDirectory(address); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Lstat(base)
	if err != nil {
		t.Fatal(err)
	}
	private, err := os.Lstat(filepath.Dir(address))
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := private.Sys().(*syscall.Stat_t)
	if parent.Mode().Perm() != 0o755 || !ok || owner.Uid != 0 || private.Mode().Perm() != 0o711 {
		t.Fatalf("desktop parent or guard directory permission changed: base=%v guard=%v", parent.Mode(), private.Mode())
	}
}

func TestGuardRejectsSocketDirectlyInSharedOrSymlinkedDirectory(t *testing.T) {
	base := filepath.Join(t.TempDir(), "shared-runtime")
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := prepareGuardDirectory(filepath.Join(base, "guard.sock")); err == nil {
		t.Fatal("guard accepted a 0755 desktop parent")
	}
	link := filepath.Join(t.TempDir(), "linked-private")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	if err := prepareGuardDirectory(filepath.Join(link, "guard.sock")); err == nil {
		t.Fatal("guard accepted symlinked parent")
	}
}

func TestGuardRuntimeParentRejectsWorldWritableOrSymlink(t *testing.T) {
	base := filepath.Join(t.TempDir(), "runtime")
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifyGuardRuntimeParent(base); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := verifyGuardRuntimeParent(base); err == nil {
		t.Fatal("accepted writable runtime parent")
	}
	link := filepath.Join(t.TempDir(), "runtime-link")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	if err := verifyGuardRuntimeParent(link); err == nil {
		t.Fatal("accepted symlinked runtime parent")
	}
}

func TestAgentControlDirectoryOwnershipAndMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "control")
	if os.Geteuid() != 0 {
		if err := prepareAgentControlDirectory(dir, uint32(os.Geteuid()), uint32(os.Getegid())); err == nil {
			t.Fatal("non-root process provisioned an Agent control directory")
		}
		return
	}
	if err := prepareAgentControlDirectory(dir, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 65534 || owner.Gid != 65534 || info.Mode().Perm() != 0o710 {
		t.Fatalf("control directory is not dedicated Agent:group 0710: %v", info)
	}
	if err := prepareAgentControlDirectory(dir, 65534, 65534); err != nil {
		t.Fatalf("idempotent runtime prep failed: %v", err)
	}
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := prepareAgentControlDirectory(dir, 65534, 65534); err == nil {
		t.Fatal("accepted group-writable Agent control directory")
	}
}
