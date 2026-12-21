//go:build windows

package config

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestAgentConfigRejectsRestrictedCodeWriteAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-config")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	apply := func(rcMask string) {
		sddl := "D:P(A;;FA;;;SY)(A;;FA;;;" + user.User.Sid.String() + ")(A;;" + rcMask + ";;;RC)"
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	apply("FA")
	if err := checkPrivateFile(path); err == nil {
		t.Fatal("Agent config with RC write/DACL rights was accepted")
	}
	apply("0x1200a9")
	if err := checkPrivateFile(path); err != nil {
		t.Fatalf("RC read-only Agent config rejected: %v", err)
	}
}
