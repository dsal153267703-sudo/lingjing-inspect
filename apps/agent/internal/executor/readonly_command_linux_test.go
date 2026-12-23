//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadOnlyCommandLinuxSymlinkFinalHandleIsRejected(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.conf")
	link := filepath.Join(dir, "link.conf")
	if err := os.WriteFile(target, []byte("fixture=yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	opened, err := os.Open(link)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	finalPath, err := openedFileFinalPath(opened)
	if err != nil {
		t.Fatal(err)
	}
	if sameVerifiedFilePath(link, finalPath) {
		t.Fatalf("symlink resolved to itself rather than the opened target: %q", finalPath)
	}
}
