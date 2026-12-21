//go:build linux

package guard

import (
	"os/exec"
	"strings"
	"testing"
)

// An unrelated, long-lived tray advertises its Agent IPC path in argv. It
// must never be blamed for a SIGKILL merely because it remains in /proc.
func TestRunningTrayIsNotAttributedAsSignalSender(t *testing.T) {
	tray := exec.Command("sleep", "30")
	tray.Args[0] = "sentinel-tray --ipc /run/sentinel-agent/control.sock"
	if err := tray.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = tray.Process.Kill()
		_ = tray.Wait()
	}()
	result := detectKiller(4321, "signal_killed")
	if result.App != "" || result.Pid != 0 || !strings.Contains(result.Reason, "SIGKILL") || !strings.Contains(result.Reason, "未核实") {
		t.Fatalf("unrelated tray must not be accused: %+v", result)
	}
}
