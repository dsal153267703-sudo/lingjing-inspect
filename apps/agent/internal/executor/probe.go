// Package executor executes only hard-coded read-only endpoint probes.
// Wire parameters select constrained aliases, filters, and approved read-only
// file paths; they never select arbitrary executables, shells, or commands.
package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"sentinel-inspect/agent/internal/diskscan"
	"sentinel-inspect/agent/internal/procutil"
)

var sensitiveProbeLine = regexp.MustCompile(`(?i)(password|passwd|token|secret|credential|private.?key|api.?key|access.?key|encryption.?key|requirepass|masterauth|authorization|bearer\s+[a-z0-9._-]{8,}|jaas|://[^/\s:@]{1,64}:[^/\s@]{1,128}@|(?:^|[\s._-])(pwd|auth_?key)\s*[:=])`)

var linuxConfigFiles = map[string]string{
	"os-release":   "/etc/os-release",
	"proc-version": "/proc/version",
	"sshd-config":  "/etc/ssh/sshd_config",
	"nginx-conf":   "/etc/nginx/nginx.conf",
	"sysctl-conf":  "/etc/sysctl.conf",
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

// AllowedProbe independently enforces the wire's eight read-only keys and a per-key
// parameter allowlist. It is safe to call without the protocol decoder.
func AllowedProbe(key string, params map[string]any) bool {
	switch key {
	case "process_cmdlines":
		if !onlyProbeParams(params, "filter") {
			return false
		}
		if raw, present := params["filter"]; present {
			pattern, ok := raw.(string)
			if !ok || len(pattern) == 0 || len(pattern) > 128 {
				return false
			}
			if _, err := regexp.Compile(pattern); err != nil {
				return false
			}
		}
		return true
	case "service_version":
		if !onlyProbeParams(params, "service") {
			return false
		}
		service, ok := params["service"].(string)
		if !ok {
			return false
		}
		return AllowedServiceAliases[service]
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
			return alias == "os-version" || alias == "iis-version" || alias == "nginx-conf" || alias == "sshd-config"
		}
		_, ok := linuxConfigFiles[alias]
		return ok
	case "port_listen_check":
		if !onlyProbeParams(params, "port", "publicOnly") {
			return false
		}
		if value, present := params["port"]; present {
			if _, ok := probePort(value); !ok {
				return false
			}
		}
		if pub, present := params["publicOnly"]; present {
			if _, ok := pub.(bool); !ok {
				return false
			}
		}
		return true
	case "software_inventory_search":
		if !onlyProbeParams(params, "query", "includeKb") {
			return false
		}
		query, ok := params["query"].(string)
		if !ok || len(strings.TrimSpace(query)) == 0 || len(query) > 256 {
			return false
		}
		if kb, present := params["includeKb"]; present {
			if _, ok := kb.(bool); !ok {
				return false
			}
		}
		return true
	case "config_audit":
		if !onlyProbeParams(params, "target", "pattern", "expect") {
			return false
		}
		target, tOK := params["target"].(string)
		pattern, pOK := params["pattern"].(string)
		if !tOK || !pOK || !isValidConfigTarget(target) || len(pattern) == 0 || len(pattern) > 128 {
			return false
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return false
		}
		if exp, present := params["expect"]; present {
			s, ok := exp.(string)
			if !ok || (s != "must_match" && s != "must_not_match" && s != "report_only") {
				return false
			}
		}
		return true
	case "readonly_command":
		return allowedReadOnlyCommand(params)
	case "file_indicator_check":
		if !onlyProbeParams(params, "root", "filename", "contentPattern", "maxDepth") {
			return false
		}
		root, rOK := params["root"].(string)
		filename, fOK := params["filename"].(string)
		if !rOK || !fOK || !allowedRootKeys[root] || !isValidFilenameGlob(filename) {
			return false
		}
		if cp, present := params["contentPattern"]; present {
			s, ok := cp.(string)
			if !ok || len(s) == 0 || len(s) > 128 {
				return false
			}
			if _, err := regexp.Compile(s); err != nil {
				return false
			}
		}
		if md, present := params["maxDepth"]; present {
			if _, ok := probeDepth(md); !ok {
				return false
			}
		}
		return true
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
		var output []byte
		var err error
		if runtime.GOOS == "windows" {
			probeCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
			defer cancel()
			output, err = listWindowsProcesses(probeCtx)
		} else {
			output, err = runFixedProbe(ctx, timeoutMS, "/usr/bin/ps", "-eo", "pid=,args=")
		}
		if err != nil {
			return nil, err
		}
		if rawFilter, ok := params["filter"].(string); ok && rawFilter != "" {
			return matchingProbeLines(output, regexp.MustCompile(rawFilter)), nil
		}
		return redactProbeLines(output), nil
	case "service_version":
		alias := params["service"].(string)
		return executeServiceVersionProbe(ctx, alias, timeoutMS)
	case "config_grep":
		alias := params["config"].(string)
		pattern := regexp.MustCompile(params["pattern"].(string))
		var content []byte
		var err error
		if runtime.GOOS == "windows" {
			if alias == "iis-version" {
				content, err = executeServiceVersionProbe(ctx, "iis", timeoutMS)
			} else if alias == "os-version" {
				content, err = Execute(ctx, "readonly_cmd", "os-version", timeoutMS)
			} else {
				content, err = readConfigByFullDiskAlias(ctx, alias)
			}
		} else if alias == "nginx-conf" || alias == "sshd-config" {
			content, err = readConfigByFullDiskAlias(ctx, alias)
		} else {
			content, err = readSafeConfigContent(linuxConfigFiles[alias], MaxOutput)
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
		publicOnly, _ := params["publicOnly"].(bool)
		if hasPort {
			output = listeningPortLines(output, port)
		}
		if publicOnly {
			var pubOut bytes.Buffer
			for _, line := range bytes.Split(output, []byte{'\n'}) {
				if isPublicBindLine(string(line), runtime.GOOS) {
					pubOut.Write(line)
					pubOut.WriteByte('\n')
				}
			}
			return pubOut.Bytes(), nil
		}
		return output, nil
	case "software_inventory_search":
		query := params["query"].(string)
		includeKB, _ := params["includeKb"].(bool)
		invSearchMu.RLock()
		fn := invSearchFn
		invSearchMu.RUnlock()
		if fn == nil {
			return nil, errors.New("inventory search collector not initialized")
		}
		searchCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
		defer cancel()
		return fn(searchCtx, query, includeKB)
	case "config_audit":
		auditCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
		defer cancel()
		return executeConfigAuditProbe(auditCtx, params)
	case "readonly_command":
		return executeReadOnlyCommand(ctx, params, timeoutMS)
	case "file_indicator_check":
		indCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
		defer cancel()
		return executeFileIndicatorProbe(indCtx, params)
	default:
		return nil, errors.New("unapproved read-only probe")
	}
}

func readConfigByFullDiskAlias(ctx context.Context, alias string) ([]byte, error) {
	want := ""
	var defaults []string
	switch alias {
	case "nginx-conf":
		want = "nginx.conf"
		if runtime.GOOS != "windows" {
			defaults = []string{"/etc/nginx/nginx.conf"}
		}
	case "sshd-config":
		want = "sshd_config"
		if runtime.GOOS != "windows" {
			defaults = []string{"/etc/ssh/sshd_config"}
		}
	default:
		return nil, errors.New("config file not found")
	}
	idx := diskscan.BuildHostIndex(ctx, discoverRunningAppDirs(ctx), 0)
	seen := make(map[string]bool, 8)
	var combined bytes.Buffer
	appendFile := func(p string) {
		cleaned := filepath.Clean(p)
		if seen[cleaned] {
			return
		}
		seen[cleaned] = true
		raw, rErr := readSafeConfigContent(cleaned, 256<<10)
		if rErr != nil {
			return
		}
		if combined.Len()+len(raw)+len(cleaned)+16 > MaxOutput {
			return
		}
		combined.WriteString("# file: ")
		combined.WriteString(cleaned)
		combined.WriteByte('\n')
		combined.Write(raw)
		combined.WriteByte('\n')
	}
	for _, p := range defaults {
		appendFile(p)
	}
	for _, p := range idx.ConfigFilesByBase[want] {
		appendFile(p)
	}
	if combined.Len() == 0 {
		return nil, errors.New("config file not found on host")
	}
	return combined.Bytes(), nil
}

func runFixedProbe(ctx context.Context, timeoutMS int, binary string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	procutil.ConfigureSilent(cmd)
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
