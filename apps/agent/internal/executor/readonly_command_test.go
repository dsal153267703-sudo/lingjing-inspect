package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestReadOnlyCommandAllowsOnlyFixedTemplatesAndScalarParams(t *testing.T) {
	valid := []map[string]any{
		{"commandId": "package_version", "subject": "nginx"},
		{"commandId": "package_version", "subject": "libssl3"},
	}
	file := "/etc/ssh/sentinel-nonexistent.conf"
	if runtime.GOOS == "windows" {
		file = `C:\ProgramData\SentinelQA\sentinel-nonexistent.conf`
	}
	valid = append(valid, map[string]any{
		"commandId": "file_grep", "subject": file, "pattern": `PermitRootLogin\s+no`, "expect": "must_match",
	})
	for _, params := range valid {
		if !AllowedProbe("readonly_command", params) {
			t.Fatalf("rejected approved fixed read-only command: %+v", params)
		}
	}
	invalid := []map[string]any{
		{"commandId": "shell", "subject": "nginx"},
		{"commandId": "package_version", "subject": "-a"},
		{"commandId": "package_version", "subject": "nginx;whoami"},
		{"commandId": "package_version", "subject": "nginx", "command": "cmd.exe /c whoami"},
		{"commandId": "package_version", "subject": "nginx", "args": []string{"--scripts"}},
		{"commandId": "file_grep", "subject": file},
		{"commandId": "file_grep", "subject": file, "pattern": "("},
		{"commandId": "file_grep", "subject": file, "pattern": ".", "expect": "unknown"},
		{"commandId": "file_grep", "subject": file, "pattern": ".", "shell": "sh"},
		{"commandId": "file_grep", "subject": "../../etc/shadow", "pattern": "."},
	}
	for _, params := range invalid {
		if AllowedProbe("readonly_command", params) {
			t.Fatalf("allowed unsafe command: %+v", params)
		}
		if data, err := ExecuteProbe(context.Background(), "readonly_command", params, 1000); err == nil || data != nil {
			t.Fatalf("executed unsafe command: %+v", params)
		}
	}
}

func TestReadOnlyCommandExecutesLocalFixedGrepAndEvaluatesRE2OnIWorkspaceFixture(t *testing.T) {
	file := filepath.Join(t.TempDir(), "probe.conf")
	if err := os.WriteFile(file, []byte("enabled = true\ndebug = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opened, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	for _, tc := range []struct {
		pattern string
		expect  string
		matched bool
		status  string
	}{
		{`enabled\s*=\s*true`, "must_match", true, "compliant"},
		{`debug\s*=\s*true`, "must_match", false, "non_compliant"},
		{`unsafe\s*=`, "must_not_match", false, "compliant"},
	} {
		result := readOnlyCommandResult{Probe: "readonly_command", CommandID: "file_grep", Subject: file, ExitCode: -1, Status: "unassessed"}
		executeValidatedFileGrep(context.Background(), opened, regexp.MustCompile(tc.pattern), tc.expect, &result)
		if !result.Complete || result.ExitCode != 0 || result.Matched != tc.matched || result.Status != tc.status {
			t.Fatalf("fixed local command failed pattern %q: %+v", tc.pattern, result)
		}
		if tc.matched && !strings.Contains(result.Stdout, "enabled = true") {
			t.Fatalf("actual local stdout missing expected evidence: %+v", result)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	timed := readOnlyCommandResult{Probe: "readonly_command", CommandID: "file_grep", Subject: file, ExitCode: -1, Status: "unassessed"}
	executeValidatedFileGrep(ctx, opened, regexp.MustCompile("enabled"), "must_match", &timed)
	if timed.Complete || timed.Status == "compliant" {
		t.Fatalf("cancelled local command was marked compliant: %+v", timed)
	}
}

func TestReadOnlyCommandLocalOutputLimitFailsClosed(t *testing.T) {
	file := filepath.Join(t.TempDir(), "many-lines.conf")
	if err := os.WriteFile(file, []byte(strings.Repeat("x\n", 220000)), 0o600); err != nil {
		t.Fatal(err)
	}
	opened, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	result := readOnlyCommandResult{Probe: "readonly_command", CommandID: "file_grep", Subject: file, ExitCode: -1, Status: "unassessed"}
	executeValidatedFileGrep(context.Background(), opened, regexp.MustCompile("x"), "must_match", &result)
	if result.Complete || result.Status == "compliant" {
		t.Fatalf("output above 1 MiB was incorrectly accepted: %+v", result)
	}
}

func TestReadOnlyCommandOpenedHandleCannotBeRedirectedByPathExchange(t *testing.T) {
	dir := t.TempDir()
	requested := filepath.Join(dir, "current.conf")
	archived := filepath.Join(dir, "archived.conf")
	replacement := filepath.Join(dir, "replacement.conf")
	if err := os.WriteFile(requested, []byte("original_marker=yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(replacement, []byte("replacement_marker=yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opened, err := os.Open(requested)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if err := os.Rename(requested, archived); err != nil {
		if runtime.GOOS != "windows" || !errors.Is(err, syscall.Errno(32)) {
			t.Fatalf("unable to exercise or prove OS denial of handle/path exchange on I: fixture: %v", err)
		}
		// Windows os.Open denies FILE_SHARE_DELETE here. The pathname cannot be
		// replaced while this handle is live, which independently blocks the swap.
		result := readOnlyCommandResult{Probe: "readonly_command", CommandID: "file_grep", Subject: requested, ExitCode: -1, Status: "unassessed"}
		executeValidatedFileGrep(context.Background(), opened, regexp.MustCompile("original_marker"), "must_match", &result)
		if !result.Complete || !result.Matched || !strings.Contains(result.Stdout, "original_marker") {
			t.Fatalf("opened file changed after sharing violation: %+v", result)
		}
		return
	}
	if err := os.Rename(replacement, requested); err != nil {
		t.Fatal(err)
	}
	result := readOnlyCommandResult{Probe: "readonly_command", CommandID: "file_grep", Subject: requested, ExitCode: -1, Status: "unassessed"}
	executeValidatedFileGrep(context.Background(), opened, regexp.MustCompile("original_marker"), "must_match", &result)
	if !result.Complete || !result.Matched || !strings.Contains(result.Stdout, "original_marker") ||
		strings.Contains(result.Stdout, "replacement_marker") {
		t.Fatalf("fixed CLI reopened the swapped pathname rather than the verified handle: %+v", result)
	}
	finalPath, err := openedFileFinalPath(opened)
	if err != nil {
		t.Fatal(err)
	}
	if sameVerifiedFilePath(requested, finalPath) {
		t.Fatalf("renamed handle still claims to be the original pathname: %s", finalPath)
	}
}

func TestReadOnlyCommandRejectsEscapedLinkedHandleBeforeExecution(t *testing.T) {
	file := filepath.Join(t.TempDir(), "probe.conf")
	if err := os.WriteFile(file, []byte("fixture=yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	requested := "/etc/ssh/probe.conf"
	escaped := "/var/log/secret.conf"
	if runtime.GOOS == "windows" {
		requested = `C:\ProgramData\SentinelQA\probe.conf`
		escaped = `C:\Windows\System32\probe.conf`
	}
	if isVerifiedConfigHandle(requested, escaped, info) {
		t.Fatal("linked/reparsed handle escaping approved roots was accepted")
	}
	if isVerifiedConfigHandle(requested, requested, info) == false {
		t.Fatal("valid regular handle under approved root was rejected")
	}
}

func TestReadOnlyCommandKernelFinalPathIdentifiesOpenedIWorkspaceFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "probe.conf")
	if err := os.WriteFile(file, []byte("fixture=yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opened, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	finalPath, err := openedFileFinalPath(opened)
	if err != nil || !sameVerifiedFilePath(file, finalPath) {
		t.Fatalf("kernel final path mismatch: requested=%q actual=%q err=%v", file, finalPath, err)
	}
}

func TestReadOnlyCommandMissingFileNeverReportsCompliant(t *testing.T) {
	file := "/opt/sentinel-missing-qa/probe.conf"
	if runtime.GOOS == "windows" {
		file = `C:\ProgramData\SentinelMissingQA\probe.conf`
	}
	data, err := ExecuteProbe(context.Background(), "readonly_command", map[string]any{
		"commandId": "file_grep", "subject": file, "pattern": "PermitRootLogin", "expect": "must_not_match",
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var result readOnlyCommandResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.Probe != "readonly_command" || result.CommandID != "file_grep" || result.Subject != file ||
		result.Complete || result.Status == "compliant" {
		t.Fatalf("missing file incorrectly passed the check: %+v", result)
	}
}

func TestReadOnlyCommandVersionParsingAndRegistryAmbiguityHelpers(t *testing.T) {
	for _, version := range []string{"1.2.3", "2:1.1.1w-0+deb12u1", "v24.1"} {
		if !validObservedVersion(version) {
			t.Fatalf("rejected ordinary version %q", version)
		}
	}
	for _, version := range []string{"", "1.2.3\nother", "1.2.3;calc", strings.Repeat("x", 129)} {
		if validObservedVersion(version) {
			t.Fatalf("accepted unsafe version %q", version)
		}
	}
	regOutput := []byte("    DisplayName    REG_SZ    Example App\r\n    DisplayVersion    REG_SZ    1.2.3\r\n")
	if value := parseRegistryValue(regOutput, "DisplayVersion"); value != "1.2.3" {
		t.Fatalf("wrong DisplayVersion parse: %q", value)
	}
}
