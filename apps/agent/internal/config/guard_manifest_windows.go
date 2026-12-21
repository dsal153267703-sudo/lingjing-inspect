//go:build windows

package config

import "os"

func checkGuardPrivateDir(path string, _ os.FileInfo) error {
	return verifyPrivateWindowsACL(path, windowsACLPolicy{label: "Guard manifest directory", isDirectory: true})
}
