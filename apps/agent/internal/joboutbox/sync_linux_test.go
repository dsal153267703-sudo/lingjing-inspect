//go:build linux

package joboutbox

import (
	"path/filepath"
	"testing"
)

func TestSyncOutboxDirectory(t *testing.T) {
	if err := syncOutboxDirectory(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := syncOutboxDirectory(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing directory was treated as durable")
	}
}
