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
		result = append(result, RunningProcess{
			PID:     pid,
			Name:    name,
			ExePath: exe,
			WorkDir: cwd,
			Args:    args,
		})
	}
	return result
}
