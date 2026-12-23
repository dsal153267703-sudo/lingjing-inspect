package protocol

import "testing"

func TestReadOnlyCommandFrameRejectsRawShellAndUnexpectedArguments(t *testing.T) {
	for _, raw := range []string{
		`{"t":"readonly_probe","reqId":"q","probeKey":"readonly_command","params":{"commandId":"package_version","subject":"nginx"},"timeoutMs":1000}`,
		`{"t":"readonly_probe","reqId":"q","probeKey":"readonly_command","params":{"commandId":"file_grep","subject":"/etc/ssh/sshd_config","pattern":"PermitRootLogin","expect":"must_match"},"timeoutMs":1000}`,
	} {
		if _, err := DecodeDown([]byte(raw)); err != nil {
			t.Fatalf("rejected fixed template frame %s: %v", raw, err)
		}
	}
	for _, raw := range []string{
		`{"t":"readonly_probe","reqId":"q","probeKey":"readonly_command","params":{"commandId":"shell_exec","subject":"whoami"},"timeoutMs":1000}`,
		`{"t":"readonly_probe","reqId":"q","probeKey":"readonly_command","params":{"commandId":"package_version","subject":"nginx","command":"cmd.exe /c whoami"},"timeoutMs":1000}`,
		`{"t":"readonly_probe","reqId":"q","probeKey":"readonly_command","params":{"commandId":"file_grep","subject":"/etc/ssh/sshd_config"},"timeoutMs":1000}`,
		`{"t":"readonly_probe","reqId":"q","probeKey":"readonly_command","params":{"commandId":"file_grep","subject":"/etc/ssh/sshd_config","pattern":".","args":"-exec"},"timeoutMs":1000}`,
	} {
		if _, err := DecodeDown([]byte(raw)); err == nil {
			t.Fatalf("accepted raw shell or malformed template frame %s", raw)
		}
	}
}
