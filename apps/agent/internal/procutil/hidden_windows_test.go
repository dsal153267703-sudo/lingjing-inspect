//go:build windows

package procutil

import (
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

func TestConfigureSilentSetsHiddenConsoleFlags(t *testing.T) {
	cmd := exec.Command("cmd.exe")
	ConfigureSilent(cmd)
	if cmd.SysProcAttr == nil {
		t.Fatal("expected SysProcAttr to be initialized")
	}
	if !cmd.SysProcAttr.HideWindow {
		t.Fatal("expected HideWindow=true")
	}
	if cmd.SysProcAttr.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
		t.Fatalf("expected CREATE_NO_WINDOW flag, got 0x%x", cmd.SysProcAttr.CreationFlags)
	}
	// Idempotent and nil-safe
	ConfigureSilent(nil)
}
