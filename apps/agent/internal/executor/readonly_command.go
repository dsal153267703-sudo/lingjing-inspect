package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"sentinel-inspect/agent/internal/procutil"
)

const maxReadOnlyCommandFile = 512 << 10

var safePackageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)
var allowedConfigFileSuffixes = []string{
	".conf", ".cfg", ".ini", ".xml", ".yml", ".yaml", ".properties", ".txt",
	".json", ".toml", ".config", ".defs",
}

type readOnlyCommandResult struct {
	Probe     string `json:"probe"`
	CommandID string `json:"commandId"`
	Subject   string `json:"subject"`
	Pattern   string `json:"pattern,omitempty"`
	Tool      string `json:"tool"`
	ExitCode  int    `json:"exitCode"`
	Stdout    string `json:"stdout"`
	Complete  bool   `json:"complete"`
	Installed bool   `json:"installed"`
	Version   string `json:"version"`
	Matched   bool   `json:"matched"`
	Status    string `json:"status"`
}

func allowedReadOnlyCommand(params map[string]any) bool {
	commandID, ok := params["commandId"].(string)
	if !ok {
		return false
	}
	subject, ok := params["subject"].(string)
	if !ok {
		return false
	}
	switch commandID {
	case "package_version":
		return onlyProbeParams(params, "commandId", "subject") && safePackageName.MatchString(subject) && !strings.Contains(subject, "..")
	case "file_grep":
		if !onlyProbeParams(params, "commandId", "subject", "pattern", "expect") || !isAllowedConfigFile(subject) {
			return false
		}
		pattern, ok := params["pattern"].(string)
		if !ok || len(pattern) == 0 || len(pattern) > 128 || !utf8.ValidString(pattern) {
			return false
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return false
		}
		if rawExpect, present := params["expect"]; present {
			expect, ok := rawExpect.(string)
			if !ok || (expect != "must_match" && expect != "must_not_match" && expect != "report_only") {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func isAllowedConfigFile(subject string) bool {
	if !isAllowedConfigFilePath(subject) {
		return false
	}
	if info, err := os.Lstat(subject); err == nil {
		return info.Mode().IsRegular() && info.Size() <= maxReadOnlyCommandFile
	} else if !os.IsNotExist(err) {
		return false
	}
	return true
}

func isAllowedConfigFilePath(subject string) bool {
	if len(subject) == 0 || len(subject) > 512 || strings.TrimSpace(subject) != subject ||
		strings.Contains(subject, "..") || !utf8.ValidString(subject) || IsDeniedSecretPath(subject) ||
		!filepath.IsAbs(subject) || filepath.Clean(subject) != subject || !isAllowedConfigDirectory(filepath.Dir(subject)) {
		return false
	}
	base := filepath.Base(subject)
	if !isPlainDirectorySegment(base) {
		return false
	}
	lower := strings.ToLower(base)
	allowed := lower == "os-release" || lower == "sshd_config"
	for _, suffix := range allowedConfigFileSuffixes {
		if strings.HasSuffix(lower, suffix) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	return allowed
}

type fixedCommandOutput struct {
	stdout   []byte
	exitCode int
	complete bool
}

func runReadOnlyFixedCommand(ctx context.Context, executable string, args ...string) fixedCommandOutput {
	return runReadOnlyFixedCommandInput(ctx, nil, executable, args...)
}

func runReadOnlyFixedCommandInput(ctx context.Context, input *os.File, executable string, args ...string) fixedCommandOutput {
	result := fixedCommandOutput{exitCode: -1}
	if ctx.Err() != nil {
		return result
	}
	cmd := exec.CommandContext(ctx, executable, args...)
	procutil.ConfigureSilent(cmd)
	// ConfigureSilent removes interactive stdin. Reattach only the already
	// verified file handle, never a pathname that can be swapped before exec.
	if input != nil {
		cmd.Stdin = input
	}
	var stdout, stderr limitedBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if ctx.Err() != nil || stdout.exceeded || stderr.exceeded || len(stdout.bytes)+len(stderr.bytes) > MaxOutput {
		return result
	}
	result.stdout = stdout.bytes
	if runErr == nil {
		result.exitCode = 0
		result.complete = true
		return result
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		result.exitCode = exitErr.ExitCode()
		// Stderr can contain host details, so it is never returned to the manager.
		result.complete = len(stderr.bytes) == 0
	}
	return result
}

func marshalReadOnlyCommandResult(result readOnlyCommandResult) ([]byte, error) {
	return json.Marshal(result)
}

func executeReadOnlyCommand(ctx context.Context, params map[string]any, timeoutMS int) ([]byte, error) {
	commandID := params["commandId"].(string)
	subject := params["subject"].(string)
	result := readOnlyCommandResult{
		Probe: "readonly_command", CommandID: commandID, Subject: subject,
		ExitCode: -1, Status: "unassessed",
	}
	cmdCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()
	switch commandID {
	case "package_version":
		if runtime.GOOS == "windows" {
			executeWindowsPackageVersion(cmdCtx, &result)
		} else {
			executeLinuxPackageVersion(cmdCtx, &result)
		}
	case "file_grep":
		result.Pattern = params["pattern"].(string)
		executeFixedFileGrep(cmdCtx, params, &result)
	}
	return marshalReadOnlyCommandResult(result)
}

func validObservedVersion(value string) bool {
	if len(value) == 0 || len(value) > 128 || !utf8.ValidString(value) || strings.ContainsAny(value, "\r\n\t") {
		return false
	}
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(".+:~_-", r) {
			continue
		}
		return false
	}
	return true
}

func executeLinuxPackageVersion(ctx context.Context, result *readOnlyCommandResult) {
	var binary string
	var args []string
	for _, spec := range []struct {
		preferred string
		tool      string
		args      []string
	}{
		{"/usr/bin/dpkg-query", "dpkg-query", []string{"-W", "-f=${Version}\\n", "--", result.Subject}},
		{"/usr/bin/rpm", "rpm", []string{"-q", "--qf", "%{VERSION}-%{RELEASE}\\n", "--", result.Subject}},
	} {
		candidate := resolveTrustedLinuxBinary(spec.preferred)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			binary, result.Tool, args = candidate, spec.tool, spec.args
			break
		}
	}
	if binary == "" {
		return
	}
	out := runReadOnlyFixedCommand(ctx, binary, args...)
	result.ExitCode = out.exitCode
	if !out.complete || out.exitCode != 0 || !utf8.Valid(out.stdout) {
		return
	}
	version := strings.TrimSpace(string(out.stdout))
	if !validObservedVersion(version) {
		return
	}
	result.Stdout = version
	result.Version = version
	result.Installed = true
	result.Complete = true
	result.Status = "observed"
}

func windowsRegBinary() string {
	root := os.Getenv("SystemRoot")
	if root == "" || !filepath.IsAbs(root) || strings.Contains(root, "..") {
		return ""
	}
	return filepath.Join(root, "System32", "reg.exe")
}

func parseRegistryValue(output []byte, name string) string {
	if !utf8.Valid(output) {
		return ""
	}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.EqualFold(fields[0], name) && strings.HasPrefix(fields[1], "REG_") {
			return strings.Join(fields[2:], " ")
		}
	}
	return ""
}

func executeWindowsPackageVersion(ctx context.Context, result *readOnlyCommandResult) {
	result.Tool = "reg"
	reg := windowsRegBinary()
	if reg == "" {
		return
	}
	roots := []string{
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
	}
	var exactVersions []string
	for _, root := range roots {
		search := runReadOnlyFixedCommand(ctx, reg, "query", root, "/s", "/f", result.Subject, "/d")
		result.ExitCode = search.exitCode
		if !search.complete || (search.exitCode != 0 && search.exitCode != 1) || !utf8.Valid(search.stdout) {
			return
		}
		if search.exitCode == 1 {
			continue
		}
		var keys []string
		canonicalRoot := strings.Replace(root, "HKLM", "HKEY_LOCAL_MACHINE", 1)
		for _, line := range strings.Split(string(search.stdout), "\n") {
			key := strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToLower(key), strings.ToLower(canonicalRoot+`\`)) && len(key) <= 512 &&
				!strings.ContainsAny(key, "\r\n\x00") {
				keys = append(keys, key)
			}
		}
		if len(keys) > 16 {
			return
		}
		for _, key := range keys {
			nameOut := runReadOnlyFixedCommand(ctx, reg, "query", key, "/v", "DisplayName")
			if !nameOut.complete || nameOut.exitCode != 0 {
				return
			}
			name := parseRegistryValue(nameOut.stdout, "DisplayName")
			if !strings.EqualFold(name, result.Subject) {
				continue
			}
			versionOut := runReadOnlyFixedCommand(ctx, reg, "query", key, "/v", "DisplayVersion")
			if !versionOut.complete || versionOut.exitCode != 0 {
				return
			}
			version := parseRegistryValue(versionOut.stdout, "DisplayVersion")
			if !validObservedVersion(version) {
				return
			}
			exactVersions = append(exactVersions, version)
		}
	}
	if len(exactVersions) != 1 {
		// Zero or multiple exact matches are not proof of a safe version.
		return
	}
	result.Version = exactVersions[0]
	result.Stdout = "DisplayVersion=" + exactVersions[0]
	result.ExitCode = 0
	result.Installed = true
	result.Complete = true
	result.Status = "observed"
}

func executeFixedFileGrep(ctx context.Context, params map[string]any, result *readOnlyCommandResult) {
	// The wire path is syntactically constrained before opening. The object
	// actually opened is then checked by handle, making a path swap harmless.
	if !isAllowedConfigFilePath(result.Subject) {
		return
	}
	file, err := os.Open(result.Subject)
	if err != nil {
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return
	}
	real, err := openedFileFinalPath(file)
	if err != nil || !isVerifiedConfigHandle(result.Subject, real, info) {
		return
	}
	expect, _ := params["expect"].(string)
	executeValidatedFileGrep(ctx, file, regexp.MustCompile(result.Pattern), expect, result)
	if after, err := file.Stat(); err != nil || !os.SameFile(info, after) ||
		info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) {
		result.Complete = false
		result.Status = "unassessed"
	}
}

func isVerifiedConfigHandle(requested, opened string, info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Size() <= maxReadOnlyCommandFile &&
		sameVerifiedFilePath(requested, opened) &&
		isAllowedConfigFilePath(opened) && isAllowedConfigDirectory(filepath.Dir(opened))
}

func sameVerifiedFilePath(requested, opened string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(requested, opened)
	}
	return requested == opened
}

// executeValidatedFileGrep is an internal command/output primitive. Only the
// production wrapper above may pass a wire-supplied file after verifying the
// opened handle's final path and Fstat. Tests use an I: fixture handle.
func executeValidatedFileGrep(ctx context.Context, input *os.File, pattern *regexp.Regexp, expect string, result *readOnlyCommandResult) {
	result.Tool = "grep"
	if runtime.GOOS == "windows" {
		result.Tool = "findstr"
	}
	var out fixedCommandOutput
	if runtime.GOOS == "windows" {
		binary := filepath.Join(os.Getenv("SystemRoot"), "System32", "findstr.exe")
		if windowsRegBinary() == "" {
			return
		}
		if _, err := input.Seek(0, io.SeekStart); err != nil {
			return
		}
		out = runReadOnlyFixedCommandInput(ctx, input, binary, "/N", "/R", "/C:.*")
	} else {
		binary := resolveTrustedLinuxBinary("/usr/bin/grep")
		if _, err := input.Seek(0, io.SeekStart); err != nil {
			return
		}
		out = runReadOnlyFixedCommandInput(ctx, input, binary, "-n", "-E", "^")
	}
	result.ExitCode = out.exitCode
	if !out.complete || (out.exitCode != 0 && out.exitCode != 1) || !utf8.Valid(out.stdout) || bytes.IndexByte(out.stdout, 0) >= 0 {
		return
	}
	var evidence bytes.Buffer
	redacted := false
	for _, numberedLine := range bytes.Split(out.stdout, []byte{'\n'}) {
		if len(numberedLine) == 0 {
			continue
		}
		colon := bytes.IndexByte(numberedLine, ':')
		if colon <= 0 {
			return
		}
		line := numberedLine[colon+1:]
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if sensitiveProbeLine.Match(line) {
			redacted = true
			continue
		}
		if pattern.Match(line) {
			result.Matched = true
			if evidence.Len()+len(numberedLine)+1 > MaxOutput {
				return
			}
			evidence.Write(numberedLine)
			evidence.WriteByte('\n')
		}
	}
	result.Stdout = evidence.String()
	if redacted {
		// An excluded secret line could match the rule; do not assert compliance.
		return
	}
	result.Complete = true
	switch expect {
	case "must_match":
		if result.Matched {
			result.Status = "compliant"
		} else {
			result.Status = "non_compliant"
		}
	case "must_not_match":
		if result.Matched {
			result.Status = "non_compliant"
		} else {
			result.Status = "compliant"
		}
	default:
		result.Status = "observed"
	}
}
