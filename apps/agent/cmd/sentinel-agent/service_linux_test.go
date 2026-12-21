//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestControlDirectoryRequiresDedicatedAgentOwnership(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "control")
	if err := os.Mkdir(dir, 0o710); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o710); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		if err := prepareControlDir(dir, 1234); err == nil {
			t.Fatal("accepted root as the untrusted Agent")
		}
		return
	}
	if err := prepareControlDir(dir, 1234); err != nil {
		t.Fatalf("dedicated non-root Agent directory rejected: %v", err)
	}
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := prepareControlDir(dir, 1234); err == nil {
		t.Fatal("accepted group-writable control directory")
	}
}
