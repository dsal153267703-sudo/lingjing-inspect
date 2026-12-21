//go:build windows

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const winProcessCommandLineInfo int32 = 60

type windowsProcessInfo struct {
	ProcessId      uint32 `json:"ProcessId"`
	ParentPid      uint32 `json:"ParentPid"`
	Name           string `json:"Name"`
	ExecutablePath string `json:"ExecutablePath,omitempty"`
	CommandLine    string `json:"CommandLine,omitempty"`
}

func queryLimitedCommandLine(handle windows.Handle) string {
	const maxBuf = 32768
	buf := make([]byte, 4096)
	var retLen uint32
	err := windows.NtQueryInformationProcess(
		handle,
		winProcessCommandLineInfo,
		unsafe.Pointer(&buf[0]),
		uint32(len(buf)),
		&retLen,
	)
	if err != nil && retLen > uint32(len(buf)) && retLen <= maxBuf {
		buf = make([]byte, retLen)
		err = windows.NtQueryInformationProcess(
			handle,
			winProcessCommandLineInfo,
			unsafe.Pointer(&buf[0]),
			uint32(len(buf)),
			&retLen,
		)
	}
	if err != nil || len(buf) < int(unsafe.Sizeof(windows.NTUnicodeString{})) {
		return ""
	}
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	if us.Buffer == nil || us.Length == 0 || int(us.Length) > len(buf) {
		return ""
	}
	baseAddr := uintptr(unsafe.Pointer(&buf[0]))
	bufPtr := uintptr(unsafe.Pointer(us.Buffer))
	if bufPtr < baseAddr || bufPtr+uintptr(us.Length) > baseAddr+uintptr(len(buf)) {
		return ""
	}
	out := us.String()
	runtime.KeepAlive(buf)
	if len(out) > 1024 {
		out = out[:1024]
	}
	if sensitiveProbeLine.MatchString(out) {
		return "<redacted>"
	}
	return out
}

func shouldReadWinCmdline(name string) bool {
	lower := strings.ToLower(name)
	for _, token := range []string{"java", "node", "python", "dotnet", "php", "nginx", "httpd", "redis", "mysql", "postgres", "tomcat", "nacos"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// listWindowsProcesses enumerates running processes using read-only native Win32
// Toolhelp, QueryFullProcessImageName, and ProcessCommandLineInformation (class 60)
// instead of spawning powershell.exe or requesting PROCESS_VM_READ.
func listWindowsProcesses(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, err
	}

	const maxProcesses = 4096
	processes := make([]windowsProcessInfo, 0, 128)
	buf := make([]uint16, 1024)
	for len(processes) < maxProcesses {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pid := entry.ProcessID
		name := filepath.Base(windows.UTF16ToString(entry.ExeFile[:]))
		info := windowsProcessInfo{
			ProcessId: pid,
			ParentPid: entry.ParentProcessID,
			Name:      name,
		}
		if pid > 4 {
			if handle, openErr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); openErr == nil {
				size := uint32(len(buf))
				if queryErr := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); queryErr == nil && size > 0 {
					info.ExecutablePath = windows.UTF16ToString(buf[:size])
				}
				if shouldReadWinCmdline(name) {
					info.CommandLine = queryLimitedCommandLine(handle)
				}
				_ = windows.CloseHandle(handle)
			}
		}
		processes = append(processes, info)
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	encoded, err := json.Marshal(processes)
	if err != nil {
		return nil, err
	}
	if len(encoded) > MaxOutput {
		return nil, errors.New("probe output exceeds 1 MiB")
	}
	return encoded, nil
}
