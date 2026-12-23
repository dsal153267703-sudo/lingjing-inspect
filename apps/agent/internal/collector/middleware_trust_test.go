package collector

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestMiddlewareCollectionDoesNotLaunchWritableVersionBinary(t *testing.T) {
	dir := t.TempDir()
	name := "nginx"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := filepath.Join(dir, name)
	marker := filepath.Join(dir, "executed.marker")
	content := "#!/bin/sh\nprintf executed > " + marker + "\n"
	if err := os.WriteFile(bin, []byte(content), 0755); err != nil {
		t.Fatal(err)
	}
	if got := runBoundedVersionCmd(context.Background(), bin, "-v"); got != "" {
		t.Fatalf("untrusted binary produced version output: %q", got)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("untrusted executable created a marker: %v", err)
	}
}
