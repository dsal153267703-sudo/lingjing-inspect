package executor

import (
	"bytes"
	"context"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestReadOnlyProbeParameterAllowlist(t *testing.T) {
	for _, valid := range []struct {
		key    string
		params map[string]any
	}{
		{"process_cmdlines", map[string]any{}},
		{"service_version", map[string]any{"service": "os"}},
		{"config_grep", map[string]any{"config": "os-version", "pattern": "ProductName"}},
		{"port_listen_check", map[string]any{}},
		{"port_listen_check", map[string]any{"port": float64(8443)}},
	} {
		if valid.key == "config_grep" && runtime.GOOS == "linux" {
			valid.params["config"] = "os-release"
		}
		if !AllowedProbe(valid.key, valid.params) {
			t.Fatalf("denied valid probe %q: %#v", valid.key, valid.params)
		}
	}
	for _, invalid := range []struct {
		key    string
		params map[string]any
	}{
		{"shell_exec", map[string]any{}},
		{"process_cmdlines", map[string]any{"command": "sh"}},
		{"service_version", map[string]any{"service": "../../bin/sh"}},
		{"config_grep", map[string]any{"config": "../../etc/shadow", "pattern": "."}},
		{"config_grep", map[string]any{"config": "os-release", "pattern": "["}},
		{"port_listen_check", map[string]any{"port": float64(65536)}},
		{"port_listen_check", map[string]any{"host": "192.0.2.1"}},
	} {
		if AllowedProbe(invalid.key, invalid.params) {
			t.Fatalf("allowed unsafe probe %q: %#v", invalid.key, invalid.params)
		}
		if output, err := ExecuteProbe(context.Background(), invalid.key, invalid.params, 1000); err == nil || output != nil {
			t.Fatalf("executed unsafe probe %q", invalid.key)
		}
	}
}

func TestReadOnlyProbeBoundsAndRedaction(t *testing.T) {
	for _, timeout := range []int{0, -1, 300001} {
		if output, err := ExecuteProbe(context.Background(), "service_version", map[string]any{"service": "os"}, timeout); err == nil || output != nil {
			t.Fatalf("accepted timeout %d", timeout)
		}
	}
	data := []byte("VERSION=1\npassword=fixture-secret\nID=kylin\n")
	got := matchingProbeLines(data, regexp.MustCompile("."))
	if !bytes.Contains(got, []byte("<redacted>")) || bytes.Contains(got, []byte("fixture-secret")) {
		t.Fatalf("config output leaked sensitive line: %q", got)
	}
	command := redactProbeLines([]byte("100 /usr/bin/ps\n101 --token fixture\n"))
	if !bytes.Contains(command, []byte("<redacted>")) || bytes.Contains(command, []byte("fixture")) {
		t.Fatalf("cmdline output leaked sensitive line: %q", command)
	}
	for _, fixture := range []struct {
		goos  string
		lines string
	}{
		{"linux", "tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\nudp UNCONN 0 0 0.0.0.0:80 0.0.0.0:*\n"},
		{"windows", "TCP 0.0.0.0:80 0.0.0.0:0 LISTENING 12\nTCP 0.0.0.0:8080 0.0.0.0:0 LISTENING 13\nTCP 0.0.0.0:80 192.0.2.1:0 ESTABLISHED 14\nUDP 0.0.0.0:80 *:* 15\n"},
	} {
		for _, line := range strings.Split(fixture.lines, "\n") {
			if strings.Contains(line, ":8080") && exactLocalPort(line, fixture.goos, 80) {
				t.Fatalf("port 80 matched 8080 on %s: %q", fixture.goos, line)
			}
			if strings.Contains(line, "ESTABLISHED") && exactLocalPort(line, fixture.goos, 80) {
				t.Fatalf("non-listener matched on %s: %q", fixture.goos, line)
			}
		}
		if !exactLocalPort(strings.Split(fixture.lines, "\n")[0], fixture.goos, 80) {
			t.Fatalf("port 80 listener not found on %s", fixture.goos)
		}
		udpFound := false
		for _, line := range strings.Split(fixture.lines, "\n") {
			if strings.HasPrefix(strings.ToLower(line), "udp ") && exactLocalPort(line, fixture.goos, 80) {
				udpFound = true
			}
		}
		if !udpFound {
			t.Fatalf("port 80 UDP binding not found on %s", fixture.goos)
		}
	}
}
