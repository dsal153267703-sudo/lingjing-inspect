//go:build linux

package protection

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"sentinel-inspect/agent/internal/procutil"
)

// IsHostShuttingDown asks the local system manager, not a peer process or an
// unauthenticated IPC message. A normal service stop must never be considered
// a host shutdown. A failed or timed-out probe is fail-closed.
func IsHostShuttingDown() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	for _, path := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			command := exec.CommandContext(ctx, path, "is-system-running")
			procutil.ConfigureSilent(command)
			command.Env = []string{"LC_ALL=C"}
			output, _ := command.Output() // systemctl uses a nonzero status for "stopping".
			return isSystemdStopping(string(output))
		}
	}
	return false
}

func isSystemdStopping(output string) bool {
	return strings.TrimSpace(output) == "stopping"
}
