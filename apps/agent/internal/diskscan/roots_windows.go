//go:build windows

package diskscan

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// osLocalDiskRoots enumerates EVERY local fixed drive (A:\..Z:\) AND mounted
// NTFS volume folder mount points (volumes mounted without a drive letter) via
// native Win32 APIs (GetLogicalDrives + FindFirstVolume + GetVolumePathNamesForVolumeName),
// never hardcoding C:/D:/E:/F: and never crawling remote SMB/NFS network shares.
// Non-system data drives/volumes are ordered BEFORE SystemDrive (e.g. C:\) so
// enterprise application volumes are always scanned first.
func osLocalDiskRoots() ([]string, map[string]bool) {
	sysDrive := strings.ToLower(strings.TrimRight(os.Getenv("SystemDrive"), `\/`))
	if sysDrive == "" {
		sysDrive = "c:"
	}
	seen := make(map[string]bool, 16)
	dataRoots := make([]string, 0, 8)
	sysRoots := make([]string, 0, 2)

	addRoot := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		cleaned := filepath.Clean(trimmed)
		if len(cleaned) == 2 && cleaned[1] == ':' {
			cleaned += `\`
		}
		key := strings.ToLower(cleaned)
		if seen[key] {
			return
		}
		seen[key] = true
		if strings.EqualFold(strings.TrimRight(cleaned, `\`), sysDrive) {
			sysRoots = append(sysRoots, cleaned)
		} else {
			dataRoots = append(dataRoots, cleaned)
		}
	}

	// 1. Enumerate all fixed drive letters A:\..Z:\
	if mask, err := windows.GetLogicalDrives(); err == nil && mask != 0 {
		for i := uint(0); i < 26; i++ {
			if mask&(1<<i) == 0 {
				continue
			}
			drive := string(rune('A'+i)) + `:\`
			ptr, pErr := windows.UTF16PtrFromString(drive)
			if pErr != nil {
				continue
			}
			if windows.GetDriveType(ptr) == windows.DRIVE_FIXED {
				addRoot(drive)
			}
		}
	}

	// 2. Enumerate mounted NTFS folder volumes (e.g. C:\DataDisk\) that have no drive letter.
	var volBuf [windows.MAX_PATH + 1]uint16
	h, err := windows.FindFirstVolume(&volBuf[0], uint32(len(volBuf)))
	if err == nil && h != windows.InvalidHandle {
		defer windows.FindVolumeClose(h)
		for {
			if windows.GetDriveType(&volBuf[0]) == windows.DRIVE_FIXED {
				var needed uint32
				pathBuf := make([]uint16, 1024)
				if pErr := windows.GetVolumePathNamesForVolumeName(&volBuf[0], &pathBuf[0], uint32(len(pathBuf)), &needed); pErr == nil {
					for i := 0; i < len(pathBuf); {
						if pathBuf[i] == 0 {
							break
						}
						end := i
						for end < len(pathBuf) && pathBuf[end] != 0 {
							end++
						}
						if mp := windows.UTF16ToString(pathBuf[i:end]); mp != "" {
							addRoot(mp)
						}
						i = end + 1
					}
				}
			}
			if nErr := windows.FindNextVolume(h, &volBuf[0], uint32(len(volBuf))); nErr != nil {
				break
			}
		}
	}

	roots := append(dataRoots, sysRoots...)
	if len(roots) == 0 {
		roots = append(roots, sysDrive+`\`)
	}
	return roots, nil
}

// isSymlinkOrReparse detects Windows symlinks and NTFS directory junctions/mount
// points so full-disk traversal can never enter a directory cycle.
func isSymlinkOrReparse(path string, d os.DirEntry) bool {
	if d.Type()&os.ModeSymlink != 0 {
		return true
	}
	info, err := d.Info()
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if data, ok := info.Sys().(*syscall.Win32FileAttributeData); ok && data != nil {
		if data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return true
		}
	}
	return false
}

// dirIdentity returns a case-insensitive canonical key for visited-directory
// deduplication across PriorityRoots and full-disk sweeps on Windows.
func dirIdentity(path string, _ os.DirEntry) string {
	return strings.ToLower(filepath.Clean(path))
}
