//go:build windows

package config

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// Windows ignores POSIX 0600. Replace inherited access with SYSTEM and the
// account performing the trusted enrollment, before writing any key bytes.
func securePrivateFile(path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sid := user.User.Sid.String()
	sddl := "D:P(A;;FA;;;SY)"
	if sid != "S-1-5-18" {
		sddl += fmt.Sprintf("(A;;FA;;;%s)", sid)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return err
	}
	applied, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	actual := applied.String()
	if !strings.Contains(actual, "D:P") || !strings.Contains(actual, "(A;;FA;;;SY)") || (sid != "S-1-5-18" && !strings.Contains(actual, "(A;;FA;;;"+sid+")")) {
		return fmt.Errorf("private config DACL not verified")
	}
	return nil
}
