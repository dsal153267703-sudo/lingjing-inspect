package executor

import (
	"os"
	"path"
	"runtime"
	"strings"
	"unicode"
)

// isAllowedConfigDirectory accepts only a canonical, absolute directory under
// fixed OS-specific configuration roots. The caller that reads files must
// resolve symlinks/reparse points and apply this check again to the resolved
// path before opening anything. This is never a shell command or executable.
func isAllowedConfigDirectory(directory string) bool {
	return isAllowedConfigDirectoryForOS(directory, runtime.GOOS)
}

func isAllowedConfigDirectoryForOS(directory, goos string) bool {
	if len(directory) == 0 || len(directory) > 512 || strings.TrimSpace(directory) != directory ||
		strings.Contains(directory, "..") || IsDeniedSecretPath(directory) {
		return false
	}
	for _, r := range directory {
		if r < 32 || r == 127 {
			return false
		}
	}
	if goos == "windows" {
		if !isAllowedWindowsConfigDirectory(directory) {
			return false
		}
	} else if goos == "linux" {
		if !isAllowedLinuxConfigDirectory(directory) {
			return false
		}
	} else {
		return false
	}
	// If the path already exists, it must really be a directory (not an
	// executable, regular file, or a symlink/reparse point). A missing directory
	// is left to the read operation to report as not found.
	if goos == runtime.GOOS {
		if info, err := os.Lstat(directory); err == nil {
			return info.IsDir()
		} else if !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func isAllowedLinuxConfigDirectory(directory string) bool {
	if !path.IsAbs(directory) || path.Clean(directory) != directory || strings.Contains(directory, "\\") {
		return false
	}
	for _, root := range []string{"/etc", "/opt", "/srv", "/usr/local", "/var/www"} {
		if directory != root && !strings.HasPrefix(directory, root+"/") {
			continue
		}
		for _, segment := range strings.Split(strings.TrimPrefix(directory, root), "/") {
			if segment == "" {
				continue
			}
			if !isPlainDirectorySegment(segment) {
				return false
			}
		}
		return true
	}
	return false
}

func isAllowedWindowsConfigDirectory(directory string) bool {
	// Reject UNC, device, drive-relative and alternate-data-stream syntax. Only
	// canonical backslash paths on the standard system drive are accepted.
	if len(directory) < 3 || (directory[0] != 'C' && directory[0] != 'c') ||
		directory[1] != ':' || directory[2] != '\\' || strings.Contains(directory, "/") ||
		strings.Contains(directory[3:], ":") || strings.HasSuffix(directory, "\\") {
		return false
	}
	segments := strings.Split(directory[3:], "\\")
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	if len(segments) == 1 && strings.EqualFold(segments[0], "ProgramData") {
		return true
	}
	if len(segments) >= 2 && strings.EqualFold(segments[0], "ProgramData") {
		return allPlainDirectorySegments(segments[1:])
	}
	if len(segments) == 1 && (strings.EqualFold(segments[0], "Program Files") || strings.EqualFold(segments[0], "Program Files (x86)")) {
		return true
	}
	if len(segments) >= 2 && (strings.EqualFold(segments[0], "Program Files") || strings.EqualFold(segments[0], "Program Files (x86)")) {
		return allPlainDirectorySegments(segments[1:])
	}
	return false
}

func allPlainDirectorySegments(segments []string) bool {
	for _, segment := range segments {
		if !isPlainDirectorySegment(segment) {
			return false
		}
	}
	return true
}

func isPlainDirectorySegment(segment string) bool {
	if segment == "" || segment == "." || strings.HasSuffix(segment, " ") || strings.HasSuffix(segment, ".") ||
		strings.HasPrefix(segment, " ") || hasExecutableSuffix(segment) {
		return false
	}
	for _, r := range segment {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._- +@", r) {
			continue
		}
		return false
	}
	return true
}

func hasExecutableSuffix(segment string) bool {
	lower := strings.ToLower(segment)
	for _, suffix := range []string{".exe", ".com", ".bat", ".cmd", ".ps1", ".sh", ".dll", ".so", ".jar", ".war"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}
