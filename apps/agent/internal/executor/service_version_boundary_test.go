package executor

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"sentinel-inspect/agent/internal/procutil"
)

func TestServiceVersionNeverExecutesApplicationWritableBinary(t *testing.T) {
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
	if procutil.TrustedVersionBinary(bin) {
		t.Fatalf("application-writable executable was trusted: %s", bin)
	}
	if _, err := runFixedProbeAllowNonZero(context.Background(), 1000, bin, "-v"); err == nil {
		t.Fatal("application-writable executable was launched by service_version")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("untrusted executable created a marker: %v", err)
	}
}

func TestServiceVersionDoesNotFallbackToUntrustedPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	name := "traefik"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	marker := filepath.Join(dir, "path-executed.marker")
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nprintf executed > "+marker+"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	_, err := executeServiceVersionProbe(context.Background(), "traefik", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("service_version launched PATH bait: %v", err)
	}
}

func TestVersionProbeDropsLoaderAndLanguageEnvironment(t *testing.T) {
	t.Setenv("LD_PRELOAD", "I:/untrusted.so")
	t.Setenv("PYTHONPATH", "I:/untrusted-python")
	t.Setenv("NODE_OPTIONS", "--require=I:/untrusted-node")
	env := strings.Join(procutil.TrustedVersionEnvironment(), "\n")
	for _, forbidden := range []string{"LD_PRELOAD", "PYTHONPATH", "NODE_OPTIONS", "untrusted"} {
		if strings.Contains(env, forbidden) {
			t.Fatalf("version probe inherited untrusted environment %q: %q", forbidden, env)
		}
	}
	if procutil.TrustedVersionWorkDir() == "" || procutil.TrustedVersionWorkDir() == t.TempDir() {
		t.Fatal("version probe lacks a fixed trusted working directory")
	}
}
