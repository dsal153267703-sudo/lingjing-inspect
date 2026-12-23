//go:build windows

package collector

import (
	"context"
	"path/filepath"
	"runtime"
	"strconv"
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
	return IsRuntimeFrameworkProcess(name)
}

func inferWindowsAppWorkDir(name string, args []string) string {
	dirs := InferAppWorkDirs(name, args)
	if len(dirs) > 0 {
		return dirs[0]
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
				proc.StartMarker = processStartMarkerFromHandle(handle)
				size := uint32(len(buf))
				if queryErr := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); queryErr == nil && size > 0 {
					proc.ExePath = windows.UTF16ToString(buf[:size])
					proc.WorkDir = filepath.Dir(proc.ExePath)
				}
				if shouldInspectProcessCmdline(name) {
					if cmdline := queryWindowsProcessCommandLine(handle); cmdline != "" {
						proc.Args = SplitWindowsCommandLine(cmdline)
						if appDir := inferWindowsAppWorkDir(name, proc.Args); appDir != "" {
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

func processStartMarkerFromHandle(handle windows.Handle) string {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &created, &exited, &kernel, &user); err != nil {
		return ""
	}
	return strconv.FormatUint(uint64(created.HighDateTime)<<32|uint64(created.LowDateTime), 16)
}

func processStartMarker(pid int) string {
	if pid <= 0 {
		return ""
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	return processStartMarkerFromHandle(handle)
}
