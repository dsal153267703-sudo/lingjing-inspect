//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func validateGuardManifestAncestry(path string) error {
	programData := os.Getenv("ProgramData")
	if !filepath.IsAbs(programData) || !strings.EqualFold(filepath.Clean(path), filepath.Join(programData, "SentinelGuard", "guard-manifest.json")) {
		return errors.New("Guard manifest must use the fixed protected ProgramData location")
	}
	return validateTrustedGuardAncestry(path)
}

func validateGuardAuditAncestry(path string) error {
	programData := os.Getenv("ProgramData")
	if !filepath.IsAbs(programData) || !strings.EqualFold(filepath.Clean(path), filepath.Join(programData, "SentinelGuardAudit", "guard.wal")) {
		return errors.New("Guard audit must use the fixed protected ProgramData location")
	}
	return validateTrustedGuardAncestry(path)
}

func validateTrustedGuardAncestry(path string) error {
	guardDir := filepath.Dir(path)
	for dir := guardDir; ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("Guard manifest has a reparse or non-directory ancestor")
		}
		if err := rejectAgentDeletableAncestor(dir, strings.EqualFold(dir, guardDir)); err != nil {
			return err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
	}
}

// A restricted LocalSystem Agent needs a normal SYSTEM pass and a restricting
// SID pass (RC/Everyone/AU/BU). On the Guard directory itself only SYSTEM and
// Administrators may hold delete/ACL rights; on OS ancestor directories such as
// C:\ and C:\ProgramData, OS-owned principals (for example TrustedInstaller)
// are normal, so only principals reachable by the restricted Agent or standard
// users are rejected.
func rejectAgentDeletableAncestor(path string, strictAdminOnly bool) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(sd)
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("Guard manifest ancestor has no DACL")
	}
	const deleteChild windows.ACCESS_MASK = 0x00000040
	danger := windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL | deleteChild
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return err
		}
		if ace == nil {
			return errors.New("Guard manifest ancestor ACE unavailable")
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("Guard manifest ancestor has an unsupported access ACE")
		}
		if ace.Mask&danger == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if strictAdminOnly {
			if sid != "S-1-5-18" && sid != "S-1-5-32-544" {
				return errors.New("Guard directory grants non-admin delete or ACL control")
			}
			continue
		}
		switch sid {
		case "S-1-5-12", "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-7", "S-1-5-4":
			return errors.New("Guard manifest ancestor grants non-admin delete or ACL control")
		}
	}
	return nil
}
