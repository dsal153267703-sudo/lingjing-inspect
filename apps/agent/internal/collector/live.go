package collector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"

	"sentinel-inspect/agent/internal/executor"
)

// Collect accepts only scopes named by the Phase 1 agent wire contract. Every
// host source is fixed in this package or in executor; callers cannot provide
// a directory, address, command or process argument.
func Collect(ctx context.Context, scopes []string) ([]Component, error) {
	if len(scopes) == 0 || len(scopes) > 8 {
		return nil, errors.New("invalid SBOM scope count")
	}
	allowedScopes := map[string]bool{
		"os_pkg": true, "middleware_runtime": true, "java_jar": true,
		"python_pip": true, "node_npm": true, "web_frameworks": true,
		"os_config": true, "ports_procs": true,
	}
	seen := map[string]bool{}
	for _, scope := range scopes {
		if !allowedScopes[scope] {
			return nil, errors.New("unknown SBOM scope")
		}
		if seen[scope] {
			return nil, errors.New("duplicate SBOM scope")
		}
		seen[scope] = true
	}
	var all []Component
	for _, scope := range scopes {
		var part []Component
		var err error
		switch scope {
		case "os_pkg":
			part, err = collectOS(ctx)
		case "middleware_runtime":
			part, err = collectMiddlewareAndRuntime(ctx)
		case "java_jar":
			part, err = collectJavaEnhanced(ctx)
		case "python_pip":
			part, err = collectPythonEnhanced(ctx)
		case "node_npm":
			part, err = collectNodeEnhanced(ctx)
		case "web_frameworks":
			part, err = collectWebFrameworks(ctx)
		case "os_config":
			part, err = collectOSConfigBaseline(ctx)
		case "ports_procs":
			part, err = collectPorts(ctx)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", scope, err)
		}
		all = append(all, part...)
		if len(all) > 250000 {
			return nil, errors.New("SBOM component limit exceeded")
		}
	}
	return all, nil
}

func collectOS(ctx context.Context) ([]Component, error) {
	if runtime.GOOS == "windows" {
		var all []Component
		for _, id := range []string{"uninstall-64", "uninstall-32"} {
			data, err := executor.Execute(ctx, "reg_query", id, 30000)
			if err != nil {
				return nil, err
			}
			all = append(all, parseWindowsUninstall(data)...)
		}
		services, err := executor.Execute(ctx, "readonly_cmd", "service-list", 30000)
		if err != nil {
			return nil, err
		}
		all = append(all, parseWindowsServices(services)...)
		return all, nil
	}
	if f, err := os.Open("/var/lib/dpkg/status"); err == nil {
		defer f.Close()
		return ParseDPKG(f)
	}
	data, err := executor.Execute(ctx, "readonly_cmd", "rpm-packages", 30000)
	if err != nil {
		return nil, err
	}
	return parseRPM(data)
}

func parseRPM(data []byte) ([]Component, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid rpm output encoding")
	}
	var result []Component
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return nil, errors.New("invalid rpm package row")
		}
		result = append(result, Component{Ecosystem: "rpm", Name: parts[0], Version: parts[1], Architecture: parts[2]})
	}
	return result, nil
}

func parseWindowsUninstall(data []byte) []Component {
	// reg.exe /s prints key headings separated by blank lines. Some entries
	// lack a DisplayName; those are not identifiable software and are ignored.
	var result []Component
	var name, version string
	flush := func() {
		if name != "" {
			result = append(result, Component{Ecosystem: "windows_uninstall", Name: name, Version: version})
		}
		name = ""
		version = ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "HKEY_") {
			flush()
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "REG_SZ" {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, fields[0]+"    "+fields[1]))
		if value == line {
			value = strings.Join(fields[2:], " ")
		}
		switch fields[0] {
		case "DisplayName":
			name = value
		case "DisplayVersion":
			version = value
		}
	}
	flush()
	return result
}

func parseWindowsServices(data []byte) []Component {
	var result []Component
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "SERVICE_NAME:") {
			continue
		}
		name := strings.TrimSpace(strings.TrimPrefix(line, "SERVICE_NAME:"))
		if name != "" {
			result = append(result, Component{Ecosystem: "windows_service", Name: name})
		}
	}
	return result
}

func collectPorts(ctx context.Context) ([]Component, error) {
	data, err := executor.Execute(ctx, "port_probe", "listening-ports", 15000)
	if err != nil {
		return nil, err
	}
	return parseListeningPorts(data), nil
}
func parseListeningPorts(data []byte) []Component {
	var result []Component
	seen := map[string]bool{}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		fields := strings.Fields(string(line))
		var address string
		if runtime.GOOS == "windows" {
			if len(fields) >= 4 && strings.EqualFold(fields[0], "TCP") && strings.EqualFold(fields[3], "LISTENING") {
				address = fields[1]
			}
		} else {
			for _, field := range fields {
				if strings.Contains(field, ":") && !strings.Contains(field, "users:") {
					address = field
					break
				}
			}
		}
		if address != "" && !seen[address] {
			seen[address] = true
			result = append(result, Component{Ecosystem: "listen_port", Name: address, Version: "LISTEN"})
		}
	}
	return result
}
