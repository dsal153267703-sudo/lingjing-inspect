//go:build windows

package collector

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const processCommandLineInformation int32 = 60

// queryWindowsProcessCommandLine reads a process's command line using ONLY the
// read-only PROCESS_QUERY_LIMITED_INFORMATION handle via ProcessCommandLineInformation
// (Windows 8.1+ / Server 2012 R2+). It never requests PROCESS_VM_READ or reads
// remote process memory, preserving strict AV/EDR trust.
func queryWindowsProcessCommandLine(handle windows.Handle) string {
	const maxCmdBuf = 32768
	buf := make([]byte, 4096)
	var retLen uint32
	err := windows.NtQueryInformationProcess(
		handle,
		processCommandLineInformation,
		unsafe.Pointer(&buf[0]),
		uint32(len(buf)),
		&retLen,
	)
	if err != nil && retLen > uint32(len(buf)) && retLen <= maxCmdBuf {
		buf = make([]byte, retLen)
		err = windows.NtQueryInformationProcess(
			handle,
			processCommandLineInformation,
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
	return out
}

func shouldInspectProcessCmdline(name string) bool {
	lower := strings.ToLower(name)
	for _, token := range []string{
		"java", "node", "python", "uvicorn", "gunicorn", "celery",
		"dotnet", "php", "ruby", "nginx", "httpd", "apache", "redis",
		"mysqld", "mariadbd", "postgres", "mongod", "tomcat", "nacos",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func inferJavaAppWorkDir(args []string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-jar" {
			candidate := strings.TrimSpace(args[i+1])
			if candidate != "" && filepath.IsAbs(candidate) {
				return filepath.Dir(candidate)
			}
		}
	}
	return ""
}

func discoverRunningProcesses(ctx context.Context) []RunningProcess {
	if ctx.Err() != nil {
		return nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil
	}

	const maxProcesses = 4096
	result := make([]RunningProcess, 0, 128)
	buf := make([]uint16, 1024)
	for len(result) < maxProcesses {
		if ctx.Err() != nil {
			break
		}
		pid := entry.ProcessID
		name := filepath.Base(windows.UTF16ToString(entry.ExeFile[:]))
		proc := RunningProcess{
			PID:  int(pid),
			Name: name,
		}
		if pid > 4 {
			if handle, openErr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); openErr == nil {
				size := uint32(len(buf))
				if queryErr := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); queryErr == nil && size > 0 {
					proc.ExePath = windows.UTF16ToString(buf[:size])
					proc.WorkDir = filepath.Dir(proc.ExePath)
				}
				if shouldInspectProcessCmdline(name) {
					if cmdline := queryWindowsProcessCommandLine(handle); cmdline != "" {
						proc.Args = SplitWindowsCommandLine(cmdline)
						if appDir := inferJavaAppWorkDir(proc.Args); appDir != "" {
							proc.WorkDir = appDir
						}
					}
				}
				_ = windows.CloseHandle(handle)
			}
		}
		result = append(result, proc)
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return result
}
