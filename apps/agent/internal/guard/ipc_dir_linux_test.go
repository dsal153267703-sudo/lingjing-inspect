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
	if parent.Mode().Perm() != 0o755 || !ok || owner.Uid != uint32(os.Geteuid()) || private.Mode().Perm() != 0o700 {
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
