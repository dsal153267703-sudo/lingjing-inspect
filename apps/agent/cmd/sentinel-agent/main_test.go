package main

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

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
