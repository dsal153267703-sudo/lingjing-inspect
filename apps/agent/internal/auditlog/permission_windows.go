//go:build windows

package auditlog

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// Windows chmod only changes the read-only attribute, not the DACL. Bind each
// on-disk audit artifact to the current service identity without running a
// shell or exposing device-secret bytes to another process.
func protectPrivate(path string, directory bool) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	sddl := fmt.Sprintf("D:P(A;%s;FA;;;%s)", flags, user.User.Sid.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return err
	}
	current, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if strings.Replace(current.String(), "D:PAI", "D:P", 1) != sd.String() {
		return errors.New("audit ACL differs from current service identity")
	}
	return nil
}
