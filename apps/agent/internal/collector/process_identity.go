package collector

import (
	"bytes"
	"strings"
)

// parseLinuxProcStartMarker extracts field 22 (starttime clock ticks) from
// /proc/<pid>/stat. The process name in parentheses may itself contain spaces
// or ')' characters, so numeric field counting must start after the last ") ".
func parseLinuxProcStartMarker(raw []byte) string {
	end := bytes.LastIndex(raw, []byte(") "))
	if end < 0 {
		return ""
	}
	fields := strings.Fields(string(raw[end+2:]))
	// field 3 (state) is index 0; field 22 is index 19.
	if len(fields) <= 19 || fields[19] == "" {
		return ""
	}
	for _, char := range fields[19] {
		if char < '0' || char > '9' {
			return ""
		}
	}
	return fields[19]
}

func processIdentityMatches(process RunningProcess) bool {
	return process.StartMarker != "" && processStartMarker(process.PID) == process.StartMarker
}
