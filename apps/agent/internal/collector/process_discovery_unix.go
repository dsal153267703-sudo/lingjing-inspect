//go:build !windows

package collector

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func discoverRunningProcesses(ctx context.Context) []RunningProcess {
	if ctx.Err() != nil {
		return nil
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	const maxProcesses = 4096
	result := make([]RunningProcess, 0, 128)
	for _, entry := range entries {
		if ctx.Err() != nil || len(result) >= maxProcesses {
			break
		}
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		base := filepath.Join("/proc", entry.Name())
		exe, _ := os.Readlink(filepath.Join(base, "exe"))
		exe = strings.TrimSuffix(exe, " (deleted)")
		cwd, _ := os.Readlink(filepath.Join(base, "cwd"))
		var args []string
		if raw, readErr := os.ReadFile(filepath.Join(base, "cmdline")); readErr == nil && len(raw) > 0 {
			if len(raw) > 32768 {
				raw = raw[:32768]
			}
			for _, part := range bytes.Split(raw, []byte{0}) {
				if len(part) == 0 {
					continue
				}
				args = append(args, string(part))
				if len(args) >= 64 {
					break
				}
			}
		}
		name := filepath.Base(exe)
		if name == "" || name == "." || name == "/" {
			if len(args) > 0 {
				name = filepath.Base(args[0])
			} else if comm, commErr := os.ReadFile(filepath.Join(base, "comm")); commErr == nil {
				name = strings.TrimSpace(string(comm))
			}
		}
		if name == "" {
			continue
		}
		proc := RunningProcess{
			PID:         pid,
			StartMarker: processStartMarker(pid),
			Name:        name,
			ExePath:     exe,
			WorkDir:     cwd,
			Args:        args,
		}
		if IsRuntimeFrameworkProcess(name) {
			// Strictly read-only /proc inspection (never ptrace, never signal, zero downtime):
			// 1. Safe allowlisted runtime-home env vars only (secrets/passwords/tokens discarded).
			if rawEnv, envErr := readSmallRegularFile(filepath.Join(base, "environ"), 64<<10); envErr == nil && len(rawEnv) > 0 {
				if parsedEnv := ParseSafeRuntimeEnv(rawEnv); len(parsedEnv) > 0 {
					proc.Env = parsedEnv
				}
			}
			// 2. Loaded JAR/WAR/EAR/WHL/DLL paths from /proc/<pid>/maps + /proc/<pid>/fd.
			proc.MappedFiles = collectProcMappedArtifacts(base)
			if proc.WorkDir == "" {
				if dirs := InferAppWorkDirs(name, args); len(dirs) > 0 {
					proc.WorkDir = dirs[0]
				}
			}
		}
		result = append(result, proc)
	}
	return result
}

func processStartMarker(pid int) string {
	if pid <= 0 {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil || len(raw) > 16<<10 {
		return ""
	}
	return parseLinuxProcStartMarker(raw)
}

func collectProcMappedArtifacts(procBase string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if len(out) >= 256 || p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	if rawMaps, err := readSmallRegularFile(filepath.Join(procBase, "maps"), 2<<20); err == nil && len(rawMaps) > 0 {
		for _, p := range ParseProcMapsJARs(bytes.NewReader(rawMaps)) {
			add(p)
		}
	}
	if fdEntries, err := os.ReadDir(filepath.Join(procBase, "fd")); err == nil {
		for i, fd := range fdEntries {
			if i >= 256 || len(out) >= 256 {
				break
			}
			target, linkErr := os.Readlink(filepath.Join(procBase, "fd", fd.Name()))
			if linkErr != nil || !filepath.IsAbs(target) || strings.HasSuffix(target, " (deleted)") {
				continue
			}
			if isInspectableMappedArtifact(target) {
				add(filepath.Clean(target))
			}
		}
	}
	return out
}
