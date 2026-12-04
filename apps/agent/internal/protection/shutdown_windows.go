//go:build windows

package protection

import "golang.org/x/sys/windows"

const smShuttingDown = 0x2000

var getSystemMetrics = windows.NewLazySystemDLL("user32.dll").NewProc("GetSystemMetrics")

// IsHostShuttingDown reads Windows' own shutdown state; it does not accept a
// local IPC claim that could suppress an unauthorized-kill report.
func IsHostShuttingDown() bool {
	if err := getSystemMetrics.Find(); err != nil {
		return false
	}
	state, _, _ := getSystemMetrics.Call(smShuttingDown)
	return state != 0
}
