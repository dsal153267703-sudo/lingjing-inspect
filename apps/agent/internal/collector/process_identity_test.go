package collector

import (
	"os"
	"strings"
	"testing"
)

func TestParseLinuxProcStartMarkerHandlesSpacesAndParenthesesInCommandName(t *testing.T) {
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "1"
	}
	fields[0] = "S"
	fields[19] = "1234567"
	raw := []byte("42 (java worker) child) " + strings.Join(fields, " "))
	if got := parseLinuxProcStartMarker(raw); got != "1234567" {
		t.Fatalf("unexpected Linux start marker %q", got)
	}
	if got := parseLinuxProcStartMarker([]byte("42 (java) S 1 2")); got != "" {
		t.Fatalf("accepted truncated proc stat: %q", got)
	}
	fields[19] = "not-a-number"
	if got := parseLinuxProcStartMarker([]byte("42 (java) " + strings.Join(fields, " "))); got != "" {
		t.Fatalf("accepted malformed start marker: %q", got)
	}
}

func TestCurrentProcessStartMarkerIsStableWithoutStoppingService(t *testing.T) {
	marker := processStartMarker(os.Getpid())
	if marker == "" {
		t.Fatal("host did not expose the current process creation marker")
	}
	process := RunningProcess{PID: os.Getpid(), StartMarker: marker}
	if !processIdentityMatches(process) {
		t.Fatal("current process creation marker changed unexpectedly")
	}
	process.StartMarker = marker + "stale"
	if processIdentityMatches(process) {
		t.Fatal("stale PID creation marker accepted")
	}
}
