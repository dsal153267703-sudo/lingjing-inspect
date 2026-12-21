//go:build windows

package config

import "os"

func checkGuardSecretPermissions(path string, _ os.FileInfo) error {
	return verifyPrivateWindowsACL(path, windowsACLPolicy{label: "guard secret"})
}
