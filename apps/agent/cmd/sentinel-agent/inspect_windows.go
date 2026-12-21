//go:build windows

package main

import "golang.org/x/sys/windows"

func canInspectInstallPaths() bool {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return false
	}
	return user.User.Sid.String() == "S-1-5-18" || token.IsElevated()
}
