//go:build windows

package config

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsACLPolicy struct {
	label          string
	allowRCRead    bool
	requireRCRead  bool
	isDirectory    bool
}

const (
	windowsACLWriteMask windows.ACCESS_MASK = windows.DELETE |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.GENERIC_WRITE |
		windows.GENERIC_ALL |
		windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES |
		0x00000040 // FILE_DELETE_CHILD
	windowsACLReadMask windows.ACCESS_MASK = windows.FILE_READ_DATA | windows.GENERIC_READ | windows.GENERIC_ALL
)

// verifyPrivateWindowsACL inspects the binary Windows security descriptor
// directly instead of matching SDDL string aliases (such as LA for the built-in
// Administrator account or varying D:P/D:PAI/D:PARAI auto-inherit flags).
func verifyPrivateWindowsACL(path string, policy windowsACLPolicy) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(sd)
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("%s DACL is inheritable", policy.label)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("%s requires a protected DACL", policy.label)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%s owner unavailable", policy.label)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	current := user.User.Sid.String()
	if value := owner.String(); value != "S-1-5-18" && value != "S-1-5-32-544" && value != current {
		return fmt.Errorf("%s has an untrusted owner", policy.label)
	}
	if dacl.AceCount == 0 || dacl.AceCount > 6 {
		return fmt.Errorf("%s DACL has unexpected entry count: %d", policy.label, dacl.AceCount)
	}
	hasRCRead := false
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil || ace == nil {
			return fmt.Errorf("%s DACL ACE unavailable", policy.label)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("%s DACL has an unsupported ACE type", policy.label)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if sid == "S-1-5-18" || sid == "S-1-5-32-544" || sid == current {
			continue
		}
		if policy.allowRCRead && sid == "S-1-5-12" {
			if ace.Mask&windowsACLWriteMask != 0 {
				return fmt.Errorf("%s DACL grants restricted token write or ACL rights", policy.label)
			}
			if ace.Mask&windowsACLReadMask != 0 {
				hasRCRead = true
			}
			continue
		}
		return fmt.Errorf("%s DACL grants another principal access", policy.label)
	}
	if policy.requireRCRead && !hasRCRead {
		return fmt.Errorf("restricted Agent cannot read %s", policy.label)
	}
	return nil
}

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
	if err := verifyPrivateWindowsACL(path, windowsACLPolicy{label: "private config"}); err != nil {
		return errors.New("private config DACL not verified")
	}
	return nil
}

// LoadEncrypted must not attempt to rewrite an ACL. A restricted child token
// can read its enrolled config/key but deliberately lacks WRITE_DAC. Validate
// the private ACL instead of silently broadening it at startup.
func checkPrivateFile(path string) error {
	restricted, err := windows.GetCurrentProcessToken().IsRestricted()
	if err != nil {
		return err
	}
	return verifyPrivateWindowsACL(path, windowsACLPolicy{
		label:         "agent configuration",
		allowRCRead:   true,
		requireRCRead: restricted,
	})
}

func checkGuardReadableConfig(path string, _ uint32) error { return checkPrivateFile(path) }
