package procutil

import (
	"os/exec"
	"testing"
)

func TestConfigureSilentNilSafe(t *testing.T) {
	ConfigureSilent(nil)
	cmd := exec.Command("echo", "ok")
	ConfigureSilent(cmd)
	if cmd.Stdin != nil {
		t.Fatal("expected background probe Stdin to remain nil")
	}
}
