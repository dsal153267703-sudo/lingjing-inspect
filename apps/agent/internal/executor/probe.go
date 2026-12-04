// Package executor executes only hard-coded read-only endpoint probes.
// Wire parameters select aliases and filters, never paths, shells or commands.
package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var sensitiveProbeLine = regexp.MustCompile(`(?i)(password|passwd|token|secret|credential|private.?key|api.?key)`)

var linuxServiceVersions = map[string]command{
	"os":      {"/usr/bin/uname", []string{"-srmo"}},
	"nginx":   {"/usr/sbin/nginx", []string{"-v"}},
	"openssh": {"/usr/sbin/sshd", []string{"-V"}},
	"apache2": {"/usr/sbin/apache2", []string{"-v"}},
}

func onlyProbeParams(params map[string]any, allowed ...string) bool {
	if len(params) > len(allowed) {
		return false
	}
	for key := range params {
		found := false
		for _, permitted := range allowed {
			if key == permitted {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func probePort(value any) (int, bool) {
	switch number := value.(type) {
	case int:
		return number, number >= 1 && number <= 65535
	case float64:
		port := int(number)
		return port, number == float64(port) && port >= 1 && port <= 65535
	default:
		return 0, false
	}
}

// AllowedProbe independently enforces the wire's four keys and a per-key
// parameter allowlist. It is safe to call without the protocol decoder.
func AllowedProbe(key string, params map[string]any) bool {
	switch key {
	case "process_cmdlines":
		return onlyProbeParams(params)
	case "service_version":
		if !onlyProbeParams(params, "service") {
			return false
		}
		service, ok := params["service"].(string)
		if !ok {
			return false
		}
		if runtime.GOOS == "windows" {
			return service == "os"
		}
		_, ok = linuxServiceVersions[service]
		return ok
	case "config_grep":
		if !onlyProbeParams(params, "config", "pattern") {
			return false
		}
		alias, aliasOK := params["config"].(string)
		pattern, patternOK := params["pattern"].(string)
		if !aliasOK || !patternOK || len(pattern) == 0 || len(pattern) > 128 {
			return false
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return false
		}
		if runtime.GOOS == "windows" {
			return alias == "os-version"
		}
		return alias == "os-release" || alias == "proc-version"
	case "port_listen_check":
		if !onlyProbeParams(params, "port") {
			return false
		}
		value, present := params["port"]
		if !present {
			return true
		}
		_, ok := probePort(value)
		return ok
	default:
		return false
	}
}

// ExecuteProbe accepts only fixed read-only operations. Output and runtime are
// bounded even if a host process or package manager behaves unexpectedly.
func ExecuteProbe(ctx context.Context, key string, params map[string]any, timeoutMS int) ([]byte, error) {
	if !AllowedProbe(key, params) {
		return nil, errors.New("unapproved read-only probe or parameters")
	}
	if timeoutMS < 1 || timeoutMS > 300000 {
		return nil, errors.New("invalid probe timeout")
	}
	switch key {
	case "process_cmdlines":
		if runtime.GOOS == "windows" {
			root := os.Getenv("SystemRoot")
			if root == "" || !filepath.IsAbs(root) {
				return nil, errors.New("Windows system directory unavailable")
			}
			binary := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
			output, err := runFixedProbe(ctx, timeoutMS, binary, "-NoProfile", "-NonInteractive", "-Command", "Get-CimInstance Win32_Process | Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress")
			if err != nil {
				return nil, err
			}
			return redactProbeLines(output), nil
		}
		output, err := runFixedProbe(ctx, timeoutMS, "/usr/bin/ps", "-eo", "pid=,args=")
		if err != nil {
			return nil, err
		}
		return redactProbeLines(output), nil
	case "service_version":
		alias := params["service"].(string)
		if runtime.GOOS == "windows" {
			return Execute(ctx, "readonly_cmd", "os-version", timeoutMS)
		}
		spec := linuxServiceVersions[alias]
		return runFixedProbe(ctx, timeoutMS, spec.executable, spec.args...)
	case "config_grep":
		alias := params["config"].(string)
		pattern := regexp.MustCompile(params["pattern"].(string))
		var content []byte
		var err error
		if runtime.GOOS == "windows" {
			content, err = Execute(ctx, "readonly_cmd", "os-version", timeoutMS)
		} else {
			content, err = readBoundedFile(ctx, linuxFiles[alias])
		}
		if err != nil {
			return nil, err
		}
		return matchingProbeLines(content, pattern), nil
	case "port_listen_check":
		output, err := Execute(ctx, "port_probe", "listening-ports", timeoutMS)
		if err != nil {
			return nil, err
		}
		port, hasPort := probePort(params["port"])
		if !hasPort {
			return output, nil
		}
		return listeningPortLines(output, port), nil
	default:
		return nil, errors.New("unapproved read-only probe")
	}
}

func runFixedProbe(ctx context.Context, timeoutMS int, binary string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	var stdout, stderr limitedBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("read-only probe failed: %w", err)
	}
	if stdout.exceeded || stderr.exceeded || len(stdout.bytes)+len(stderr.bytes) > MaxOutput {
		return nil, errors.New("probe output exceeds 1 MiB")
	}
	return append(stdout.bytes, stderr.bytes...), nil
}

func redactProbeLines(data []byte) []byte {
	var output bytes.Buffer
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		if sensitiveProbeLine.Match(line) {
			line = []byte("<redacted>")
		}
		output.Write(line)
		output.WriteByte('\n')
	}
	return output.Bytes()
}

func matchingProbeLines(data []byte, pattern *regexp.Regexp) []byte {
	var output bytes.Buffer
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if !pattern.Match(line) {
			continue
		}
		if sensitiveProbeLine.Match(line) {
			line = []byte("<redacted>")
		}
		output.Write(line)
		output.WriteByte('\n')
	}
	return output.Bytes()
}

func exactLocalPort(line, goos string, port int) bool {
	fields := strings.Fields(line)
	var local string
	if goos == "windows" {
		if len(fields) < 4 {
			return false
		}
		if fields[0] == "TCP" && (len(fields) < 5 || fields[3] != "LISTENING") {
			return false
		}
		if fields[0] != "TCP" && fields[0] != "UDP" {
			return false
		}
		local = fields[1]
	} else {
		if len(fields) < 5 || !((fields[0] == "tcp" && fields[1] == "LISTEN") || (fields[0] == "udp" && fields[1] == "UNCONN")) {
			return false
		}
		local = fields[4]
	}
	separator := strings.LastIndexByte(local, ':')
	if separator < 0 || separator == len(local)-1 {
		return false
	}
	actual, err := strconv.Atoi(local[separator+1:])
	return err == nil && actual == port
}

func listeningPortLines(data []byte, port int) []byte {
	var output bytes.Buffer
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if exactLocalPort(string(line), runtime.GOOS, port) {
			output.Write(line)
			output.WriteByte('\n')
		}
	}
	return output.Bytes()
}
