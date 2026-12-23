package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"sentinel-inspect/agent/internal/executor"
	"sentinel-inspect/agent/internal/protocol"
)

func TestChunkedResponsePreservesReqIDAndSequence(t *testing.T) {
	data := []byte(strings.Repeat("x", protocol.ChunkBytes+3))
	frames, err := streamFrames("req-1", data, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 4 {
		t.Fatalf("got %d frames", len(frames))
	}
	if report, ok := frames[0].(protocol.SBOMReport); !ok || report.ReqID != "req-1" || report.TotalBytes != len(data) {
		t.Fatalf("report=%#v", frames[0])
	}
	var decoded []byte
	for i := 1; i <= 2; i++ {
		frame, ok := frames[i].(protocol.Data)
		if !ok || frame.ReqID != "req-1" || frame.Seq != i-1 || frame.Done != (i == 2) {
			t.Fatalf("chunk[%d]=%#v", i, frames[i])
		}
		if _, err := protocol.EncodeUp(frame); err != nil {
			t.Fatal(err)
		}
		part, err := base64.StdEncoding.DecodeString(frame.B64)
		if err != nil {
			t.Fatal(err)
		}
		decoded = append(decoded, part...)
	}
	if string(decoded) != string(data) {
		t.Fatal("chunk reassembly differs")
	}
	if result, ok := frames[3].(protocol.Result); !ok || !result.OK || result.ReqID != "req-1" {
		t.Fatalf("result=%#v", frames[3])
	}
}
func TestUnknownProbeIsRejectedWithoutExecution(t *testing.T) {
	a := &agent{}
	frames, err := a.handle(context.Background(), protocol.ReadOnlyProbe{
		T: "readonly_probe", ReqID: "req-2", ProbeKey: "shell_exec",
		Params: map[string]any{"command": "rm -rf /"}, TimeoutMS: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 {
		t.Fatalf("frames=%v", frames)
	}
	result, ok := frames[0].(protocol.Result)
	if !ok || result.OK || result.ReqID != "req-2" {
		t.Fatalf("result=%#v", frames[0])
	}
}

func TestReadOnlyProbeRunsFixedLocalOSCommandAndStreamsEvidence(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("the fixed OS version command is defined for Windows and Linux")
	}
	const reqID = "local-os-version-fixture"
	// A poisoned or empty PATH must not select an executable supplied by the
	// manager, an uploaded notice, or the interactive user.
	t.Setenv("PATH", "")
	ctx := context.Background()
	frames, err := (&agent{}).handle(ctx, protocol.ReadOnlyProbe{
		T: "readonly_probe", ReqID: reqID, ProbeKey: "service_version",
		Params: map[string]any{"service": "os"}, TimeoutMS: 10000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 {
		t.Fatalf("expected one local-output data frame and one result frame, got %d", len(frames))
	}
	data, ok := frames[0].(protocol.Data)
	if !ok || data.ReqID != reqID || data.Seq != 0 || !data.Done {
		t.Fatalf("unexpected local probe data frame: %#v", frames[0])
	}
	output, err := base64.StdEncoding.DecodeString(data.B64)
	if err != nil || len(bytes.TrimSpace(output)) == 0 {
		t.Fatalf("local OS command produced no usable output: %v", err)
	}
	result, ok := frames[1].(protocol.Result)
	if !ok || !result.OK || result.ReqID != reqID || result.JobKind != "probe" {
		t.Fatalf("unexpected local probe result frame: %#v", frames[1])
	}
	sum := sha256.Sum256(output)
	if result.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("result digest does not match the bytes returned by the local command")
	}
	// The same approved template is executed directly on this host, not fetched
	// through a manager-side HTTP API or supplied as a shell command in params.
	direct, err := executor.Execute(ctx, "readonly_cmd", "os-version", 10000)
	if err != nil {
		t.Fatalf("fixed local OS command failed: %v", err)
	}
	if !bytes.Equal(output, direct) {
		t.Fatalf("Agent probe output differs from its fixed local command: %q vs %q", output, direct)
	}
	if runtime.GOOS == "windows" && !bytes.Contains(output, []byte("ProductName")) {
		t.Fatalf("Windows registry command did not return ProductName: %q", output)
	}
	if runtime.GOOS == "linux" && !bytes.Contains(output, []byte("Linux")) {
		t.Fatalf("Linux uname command did not return a kernel identifier: %q", output)
	}
}

func TestReadonlyCommandWireRequestRunsFixedLocalCommand(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("package_version command template is defined for Windows and Linux")
	}
	// This is the same strict downlink shape that the manager's AgentGateway
	// dispatches. Decode it before handing it to the real Agent handler.
	const raw = `{"t":"readonly_probe","reqId":"local-package-version-fixture","probeKey":"readonly_command","params":{"commandId":"package_version","subject":"SentinelQaDefinitelyMissing"},"timeoutMs":30000}`
	request, err := protocol.DecodeDown([]byte(raw))
	if err != nil {
		t.Fatalf("manager downlink was rejected by the Go wire decoder: %v", err)
	}
	frames, err := (&agent{}).handle(context.Background(), request)
	if err != nil || len(frames) != 2 {
		t.Fatalf("Agent did not execute and stream the fixed local command: frames=%#v err=%v", frames, err)
	}
	data, ok := frames[0].(protocol.Data)
	if !ok || data.ReqID != "local-package-version-fixture" || data.Seq != 0 || !data.Done {
		t.Fatalf("unexpected command evidence frame: %#v", frames[0])
	}
	payload, err := base64.StdEncoding.DecodeString(data.B64)
	if err != nil {
		t.Fatal(err)
	}
	var evidence struct {
		Probe     string `json:"probe"`
		CommandID string `json:"commandId"`
		Subject   string `json:"subject"`
		Tool      string `json:"tool"`
		ExitCode  int    `json:"exitCode"`
		Complete  bool   `json:"complete"`
		Installed bool   `json:"installed"`
		Status    string `json:"status"`
	}
	if err := json.Unmarshal(payload, &evidence); err != nil {
		t.Fatalf("Agent did not return structured local command evidence: %v", err)
	}
	if evidence.Probe != "readonly_command" || evidence.CommandID != "package_version" ||
		evidence.Subject != "SentinelQaDefinitelyMissing" {
		t.Fatalf("wrong command template or subject in evidence: %+v", evidence)
	}
	if evidence.ExitCode < 0 {
		t.Fatalf("fixed local package command did not start: %+v", evidence)
	}
	if runtime.GOOS == "windows" && evidence.Tool != "reg" {
		t.Fatalf("Windows Agent did not use fixed local reg.exe: %+v", evidence)
	}
	if runtime.GOOS == "linux" && evidence.Tool != "dpkg-query" && evidence.Tool != "rpm" {
		t.Fatalf("Linux Agent did not use a fixed local package manager: %+v", evidence)
	}
	if evidence.Complete || evidence.Installed || evidence.Status != "unassessed" {
		t.Fatalf("a deliberately missing package was incorrectly marked compliant: %+v", evidence)
	}
	result, ok := frames[1].(protocol.Result)
	if !ok || !result.OK || result.ReqID != data.ReqID || result.JobKind != "probe" {
		t.Fatalf("unexpected command result frame: %#v", frames[1])
	}
	sum := sha256.Sum256(payload)
	if result.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("local command evidence digest does not match the Agent result")
	}
}

func TestEnrollmentInputIsSingleBoundedObject(t *testing.T) {
	if _, err := readEnrollment(strings.NewReader(`{"agentId":"fixture"}`)); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		`{"agentId":"fixture"}{"agentId":"other"}`,
		`{"unknown":"value"}`,
		strings.Repeat(" ", 64<<10+1),
	} {
		if _, err := readEnrollment(strings.NewReader(input)); err == nil {
			t.Fatalf("accepted malformed enrollment input of %d bytes", len(input))
		}
	}
}
