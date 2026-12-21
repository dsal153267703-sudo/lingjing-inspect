//go:build windows

package auditlog

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

func hasExpectedAuditACL(path, currentSID string, restricted bool) bool {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	defer runtime.KeepAlive(sd)
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 || dacl.AceCount > 4 {
		return false
	}
	hasCurrent, hasBA, hasRC := false, false, false
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		switch sid {
		case currentSID:
			hasCurrent = true
		case "S-1-5-32-544":
			hasBA = true
		case "S-1-5-12":
			if !restricted {
				return false
			}
			hasRC = true
		default:
			return false
		}
	}
	return hasCurrent && hasBA && (!restricted || hasRC)
}

// Windows chmod only changes the read-only attribute, not the DACL. Bind each
// on-disk audit artifact to the current service identity without running a
// shell or exposing device-secret bytes to another process.
func protectPrivate(path string, directory bool) error {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	restricted, err := token.IsRestricted()
	if err != nil {
		return err
	}
	currentSID := user.User.Sid.String()
	if hasExpectedAuditACL(path, currentSID, restricted) {
		return nil
	}
	sddl := privateAuditSDDL(currentSID, directory, restricted)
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
	if !hasExpectedAuditACL(path, currentSID, restricted) {
		return errors.New("audit ACL differs from current service identity")
	}
	return nil
}

func privateAuditSDDL(sid string, directory, restricted bool) string {
	flags := ""
	if directory {
		flags = "OICI"
	}
	sddl := fmt.Sprintf("D:P(A;%s;FA;;;%s)", flags, sid)
	// Administrators retain upgrade and forensic read access to both state
	// trees; this does not make the Guard-only tree reachable by RC.
	sddl += fmt.Sprintf("(A;%s;FA;;;BA)", flags)
	if restricted {
		// Restricted tokens require both the ordinary SID and a restricting
		// SID to pass Windows access checks. The Guard's unrestricted SYSTEM
		// token never receives this ACE on its separate WAL directory.
		sddl += fmt.Sprintf("(A;%s;FA;;;RC)", flags)
	}
	return sddl
}
