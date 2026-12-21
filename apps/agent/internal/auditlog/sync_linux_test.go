//go:build linux

package auditlog

import (
	"path/filepath"
	"testing"
)

func TestSyncParentDirectory(t *testing.T) {
	if err := syncParentDirectory(filepath.Join(t.TempDir(), "checkpoint")); err != nil {
		t.Fatal(err)
	}
}
