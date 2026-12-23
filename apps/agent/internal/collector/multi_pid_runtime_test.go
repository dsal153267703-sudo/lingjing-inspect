package collector

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSharedRuntimeArtifactsRetainEveryLivePID(t *testing.T) {
	write := func(t *testing.T, path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	assertBoth := func(t *testing.T, processes []RunningProcess, name, version string) {
		t.Helper()
		matches := collectLiveRunningFrameworks(context.Background(), processes, func(RunningProcess) bool { return true })
		seen := map[int]bool{}
		for _, match := range matches {
			if match.Name == name && match.Version == version && match.RuntimeStatus == "running_artifact" {
				seen[match.PID] = true
			}
		}
		if !seen[processes[0].PID] || !seen[processes[1].PID] {
			t.Fatalf("shared %s@%s lost one PID: seen=%v, all=%+v", name, version, seen, matches)
		}
	}

	t.Run("Python virtualenv", func(t *testing.T) {
		root := t.TempDir()
		site := filepath.Join(root, "lib", "python3.11", "site-packages")
		if runtime.GOOS == "windows" {
			site = filepath.Join(root, "Lib", "site-packages")
		}
		write(t, filepath.Join(site, "django-4.2.10.dist-info", "METADATA"), "Name: django\nVersion: 4.2.10\n")
		assertBoth(t, []RunningProcess{
			{PID: 1001, Name: "python", Env: map[string]string{"VIRTUAL_ENV": root}},
			{PID: 1002, Name: "python", Env: map[string]string{"VIRTUAL_ENV": root}},
		}, "django", "4.2.10")
	})

	t.Run("Node package lock", func(t *testing.T) {
		root := t.TempDir()
		write(t, filepath.Join(root, "package-lock.json"), `{"packages":{"node_modules/express":{"version":"4.18.2"}}}`)
		assertBoth(t, []RunningProcess{
			{PID: 2001, Name: "node", WorkDir: root},
			{PID: 2002, Name: "node", WorkDir: root},
		}, "express", "4.18.2")
	})

	t.Run("PHP composer lock", func(t *testing.T) {
		root := t.TempDir()
		write(t, filepath.Join(root, "composer.lock"), `{"packages":[{"name":"laravel/framework","version":"v10.45.0"}]}`)
		assertBoth(t, []RunningProcess{
			{PID: 3001, Name: "php-fpm", WorkDir: root},
			{PID: 3002, Name: "php-fpm", WorkDir: root},
		}, "laravel/framework", "10.45.0")
	})

	t.Run("Dotnet deps", func(t *testing.T) {
		root := t.TempDir()
		write(t, filepath.Join(root, "App.deps.json"), `{"libraries":{"Newtonsoft.Json/13.0.3":{"type":"package"}}}`)
		assertBoth(t, []RunningProcess{
			{PID: 4001, Name: "dotnet", WorkDir: root},
			{PID: 4002, Name: "dotnet", WorkDir: root},
		}, "Newtonsoft.Json", "13.0.3")
	})

	t.Run("Go buildinfo", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		assertBoth(t, []RunningProcess{
			{PID: 5001, Name: "go-app", ExePath: exe},
			{PID: 5002, Name: "go-app", ExePath: exe},
		}, "go", strings.TrimPrefix(runtime.Version(), "go"))
	})
}
